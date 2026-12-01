import io
import re
import csv
import uuid
import sqlite3
from pathlib import Path
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse

import httpx
from sqlalchemy import inspect as sa_inspect, text as sa_text

from text_to_sql.models import DatabaseSchema, TableSchema, TableColumn, ForeignKey
from text_to_sql.db_manager import (
    store_sqlite_db,
    store_csv_as_sqlite,
    get_db_path,
    register_postgres_session,
    get_postgres_engine,
    get_safe_postgres_display_name,
    mask_credentials_in_error,
)


def sanitize_identifier(name: str) -> str:
    """Sanitizes table or column names to alphanumeric + underscores."""
    sanitized = re.sub(r"[^\w]", "_", name.strip())
    if not sanitized or sanitized[0].isdigit():
        sanitized = f"tbl_{sanitized}"
    return sanitized


def extract_sqlite_schema(file_bytes: bytes, filename: str = "database.db", db_id: Optional[str] = None) -> DatabaseSchema:
    """
    Extracts ONLY table names, column names, primary keys, and data types from a SQLite database.
    Stores the database locally for query execution.
    SECURITY GUARANTEE: Absolutely zero row/record data is read or exported to the LLM.
    """
    session_id = db_id or f"sqlite_{uuid.uuid4().hex[:8]}"
    target_path = store_sqlite_db(file_bytes, session_id)

    conn = sqlite3.connect(str(target_path))
    cursor = conn.cursor()

    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
    tables_records = cursor.fetchall()

    table_schemas: List[TableSchema] = []
    ddl_parts: List[str] = []
    total_cols = 0

    for (tbl_name,) in tables_records:
        cursor.execute(f'PRAGMA table_info("{tbl_name}")')
        col_records = cursor.fetchall()

        cursor.execute(f'PRAGMA foreign_key_list("{tbl_name}")')
        fk_records = cursor.fetchall()

        columns: List[TableColumn] = []
        col_ddl_parts = []
        for col in col_records:
            col_name = str(col[1])
            col_type = (str(col[2]) if col[2] else "TEXT").upper()
            is_not_null = bool(col[3])
            is_pk = bool(col[5])

            columns.append(TableColumn(
                name=col_name,
                type=col_type,
                primary_key=is_pk,
                not_null=is_not_null
            ))
            total_cols += 1

            piece = f"    {col_name} {col_type}"
            if is_pk:
                piece += " PRIMARY KEY"
            elif is_not_null:
                piece += " NOT NULL"
            col_ddl_parts.append(piece)

        foreign_keys: List[ForeignKey] = []
        for fk in fk_records:
            fk_tbl = str(fk[2])
            fk_from = str(fk[3])
            fk_to = str(fk[4])
            foreign_keys.append(ForeignKey(
                table=fk_tbl,
                from_column=fk_from,
                to_column=fk_to
            ))
            col_ddl_parts.append(f"    FOREIGN KEY ({fk_from}) REFERENCES {fk_tbl}({fk_to})")

        table_schemas.append(TableSchema(
            name=tbl_name,
            columns=columns,
            foreign_keys=foreign_keys
        ))

        tbl_ddl = f"CREATE TABLE {tbl_name} (\n" + ",\n".join(col_ddl_parts) + "\n);"
        ddl_parts.append(tbl_ddl)

    conn.close()

    return DatabaseSchema(
        db_id=session_id,
        database_type="sqlite",
        dialect="SQLite",
        database_name=Path(filename).name,
        tables=table_schemas,
        ddl_summary="\n\n".join(ddl_parts),
        table_count=len(table_schemas),
        column_count=total_cols
    )


def extract_csv_schema(file_bytes: bytes, filename: str = "data.csv", db_id: Optional[str] = None) -> DatabaseSchema:
    """
    Ingests CSV into local SQLite for query execution, while extracting ONLY schema
    (table and column metadata) for the LLM.
    SECURITY GUARANTEE: The LLM receives ONLY column names and types; ZERO row values.
    """
    session_id = db_id or f"csv_{uuid.uuid4().hex[:8]}"
    target_path, table_name = store_csv_as_sqlite(file_bytes, filename, session_id)

    conn = sqlite3.connect(str(target_path))
    cursor = conn.cursor()
    cursor.execute(f'PRAGMA table_info("{table_name}")')
    col_records = cursor.fetchall()
    conn.close()

    columns: List[TableColumn] = []
    col_ddl_parts = []
    for col in col_records:
        col_name = str(col[1])
        col_type = (str(col[2]) if col[2] else "TEXT").upper()
        columns.append(TableColumn(
            name=col_name,
            type=col_type,
            primary_key=bool(col[5]),
            not_null=bool(col[3])
        ))
        col_ddl_parts.append(f"    {col_name} {col_type}")

    ddl = f"CREATE TABLE {table_name} (\n" + ",\n".join(col_ddl_parts) + "\n);"

    return DatabaseSchema(
        db_id=session_id,
        database_type="csv",
        dialect="SQLite",
        database_name=Path(filename).name,
        tables=[TableSchema(name=table_name, columns=columns, foreign_keys=[])],
        ddl_summary=ddl,
        table_count=1,
        column_count=len(columns)
    )


def extract_postgres_schema(connection_uri: str, db_id: Optional[str] = None) -> DatabaseSchema:
    """
    Connects ephemerally to a PostgreSQL database using SQLAlchemy inspect()
    to extract ONLY table names, column names, data types, primary keys, and foreign keys.
    SECURITY GUARANTEE:
    - Connection string is kept strictly in ephemeral RAM (_PG_EPHEMERAL_SESSIONS).
    - Credentials never appear in DatabaseSchema, logs, disk, or LLM payloads.
    - Absolutely zero row/record data is extracted for the LLM.
    """
    session_id = register_postgres_session(connection_uri, db_id=db_id)
    engine = get_postgres_engine(session_id)

    try:
        # Verify live connectivity in read-only mode
        with engine.connect() as conn:
            conn.execute(sa_text("SELECT 1"))

        inspector = sa_inspect(engine)
        table_names = inspector.get_table_names()

        table_schemas: List[TableSchema] = []
        ddl_parts: List[str] = []
        total_cols = 0

        for tbl_name in table_names:
            raw_cols = inspector.get_columns(tbl_name)
            pk_info = inspector.get_pk_constraint(tbl_name) or {}
            pk_cols = set(pk_info.get("constrained_columns") or [])
            fk_records = inspector.get_foreign_keys(tbl_name) or []

            columns: List[TableColumn] = []
            col_ddl_parts: List[str] = []
            for col in raw_cols:
                col_name = str(col["name"])
                col_type = str(col.get("type") or "TEXT").upper()
                is_pk = col_name in pk_cols
                is_not_null = not bool(col.get("nullable", True))

                columns.append(TableColumn(
                    name=col_name,
                    type=col_type,
                    primary_key=is_pk,
                    not_null=is_not_null
                ))
                total_cols += 1

                piece = f"    {col_name} {col_type}"
                if is_pk:
                    piece += " PRIMARY KEY"
                elif is_not_null:
                    piece += " NOT NULL"
                col_ddl_parts.append(piece)

            foreign_keys: List[ForeignKey] = []
            for fk in fk_records:
                referred_table = str(fk.get("referred_table") or "")
                constrained = fk.get("constrained_columns") or []
                referred = fk.get("referred_columns") or []
                for from_c, to_c in zip(constrained, referred):
                    foreign_keys.append(ForeignKey(
                        table=referred_table,
                        from_column=str(from_c),
                        to_column=str(to_c)
                    ))
                    col_ddl_parts.append(f"    FOREIGN KEY ({from_c}) REFERENCES {referred_table}({to_c})")

            table_schemas.append(TableSchema(
                name=tbl_name,
                columns=columns,
                foreign_keys=foreign_keys
            ))
            ddl_parts.append(f"CREATE TABLE {tbl_name} (\n" + ",\n".join(col_ddl_parts) + "\n);")

        return DatabaseSchema(
            db_id=session_id,
            database_type="postgresql",
            dialect="PostgreSQL",
            database_name=get_safe_postgres_display_name(connection_uri),
            tables=table_schemas,
            ddl_summary="\n\n".join(ddl_parts),
            table_count=len(table_schemas),
            column_count=total_cols
        )
    except Exception as e:
        raise ValueError(f"PostgreSQL connection failed: {mask_credentials_in_error(str(e))}")
    finally:
        engine.dispose()


def _split_sql_top_level_args(body: str) -> List[str]:
    """Splits comma-separated column/constraint clauses inside CREATE TABLE respecting parentheses."""
    parts: List[str] = []
    current: List[str] = []
    depth = 0
    in_single = False
    in_double = False

    for ch in body:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                chunk = "".join(current).strip()
                if chunk:
                    parts.append(chunk)
                current = []
                continue
        current.append(ch)

    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_ddl_tables(sql_text: str) -> List[TableSchema]:
    """Parses CREATE TABLE definitions from SQL DDL content without executing arbitrary SQL."""
    # Strip /* ... */ and -- ... comments
    cleaned = re.sub(r"/\*.*?\*/", " ", sql_text, flags=re.DOTALL)
    cleaned = re.sub(r"--[^\n]*", " ", cleaned)

    tables: List[TableSchema] = []
    create_pattern = re.compile(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[\w\"`\[]+\.)?([\"`\[]?[\w]+[\"`\]]?)\s*\(",
        re.IGNORECASE
    )

    pos = 0
    while True:
        match = create_pattern.search(cleaned, pos)
        if not match:
            break
        raw_name = match.group(1).strip('"`[]')
        open_idx = match.end() - 1

        depth = 0
        close_idx = -1
        in_single = False
        for i in range(open_idx, len(cleaned)):
            ch = cleaned[i]
            if ch == "'":
                in_single = not in_single
            elif not in_single:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        close_idx = i
                        break
        if close_idx == -1:
            break

        body = cleaned[open_idx + 1:close_idx]
        pos = close_idx + 1

        clauses = _split_sql_top_level_args(body)
        columns: List[TableColumn] = []
        foreign_keys: List[ForeignKey] = []
        pk_cols_table_level: set = set()

        for clause in clauses:
            upper_c = clause.upper().lstrip()
            # Skip / extract table-level constraints
            if upper_c.startswith(("PRIMARY KEY", "CONSTRAINT ")):
                pk_match = re.search(r"PRIMARY\s+KEY\s*\(([^)]+)\)", clause, re.IGNORECASE)
                if pk_match:
                    for pkc in pk_match.group(1).split(","):
                        pk_cols_table_level.add(pkc.strip().strip('"`[]'))
                fk_match = re.search(
                    r"FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+(?:[\w\"`]+\.)?([\"`\[]?[\w]+[\"`\]]?)\s*\(([^)]+)\)",
                    clause,
                    re.IGNORECASE
                )
                if fk_match:
                    foreign_keys.append(ForeignKey(
                        table=fk_match.group(2).strip('"`[]'),
                        from_column=fk_match.group(1).strip().strip('"`[]'),
                        to_column=fk_match.group(3).strip().strip('"`[]')
                    ))
                continue
            if upper_c.startswith(("FOREIGN KEY",)):
                fk_match = re.search(
                    r"FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+(?:[\w\"`]+\.)?([\"`\[]?[\w]+[\"`\]]?)\s*\(([^)]+)\)",
                    clause,
                    re.IGNORECASE
                )
                if fk_match:
                    foreign_keys.append(ForeignKey(
                        table=fk_match.group(2).strip('"`[]'),
                        from_column=fk_match.group(1).strip().strip('"`[]'),
                        to_column=fk_match.group(3).strip().strip('"`[]')
                    ))
                continue
            if upper_c.startswith(("UNIQUE", "CHECK", "INDEX", "KEY ")):
                continue

            col_match = re.match(r'^([\"`\[]?[\w]+[\"`\]]?)\s+([A-Za-z][A-Za-z0-9_\s]*(?:\([^)]*\))?)', clause)
            if not col_match:
                continue
            col_name = col_match.group(1).strip('"`[]')
            raw_type = col_match.group(2).strip()
            # Stop type before constraint keywords
            col_type = re.split(r"\b(?:PRIMARY|NOT|NULL|UNIQUE|DEFAULT|REFERENCES|CHECK|GENERATED)\b", raw_type, flags=re.IGNORECASE)[0].strip().upper() or "TEXT"
            is_pk = bool(re.search(r"\bPRIMARY\s+KEY\b", clause, re.IGNORECASE))
            is_not_null = bool(re.search(r"\bNOT\s+NULL\b", clause, re.IGNORECASE))

            inline_fk = re.search(r"REFERENCES\s+(?:[\w\"`]+\.)?([\"`\[]?[\w]+[\"`\]]?)\s*\(([^)]+)\)", clause, re.IGNORECASE)
            if inline_fk:
                foreign_keys.append(ForeignKey(
                    table=inline_fk.group(1).strip('"`[]'),
                    from_column=col_name,
                    to_column=inline_fk.group(2).strip().strip('"`[]')
                ))

            columns.append(TableColumn(
                name=col_name,
                type=col_type,
                primary_key=is_pk,
                not_null=is_not_null
            ))

        if pk_cols_table_level:
            for col in columns:
                if col.name in pk_cols_table_level:
                    col.primary_key = True

        if columns:
            tables.append(TableSchema(name=raw_name, columns=columns, foreign_keys=foreign_keys))

    return tables


def extract_sql_ddl_schema(file_bytes: bytes, filename: str = "schema.sql", db_id: Optional[str] = None) -> DatabaseSchema:
    """
    Extracts table/column metadata from a .sql DDL schema file (e.g., PostgreSQL or SQLite dump)
    and creates empty local SQLite tables so query execution can be safely tested locally.
    SECURITY GUARANTEE: Extracts only DDL metadata; never transmits row data to LLM.
    """
    session_id = db_id or f"sql_{uuid.uuid4().hex[:8]}"
    sql_text = file_bytes.decode("utf-8", errors="replace")

    tables = _parse_ddl_tables(sql_text)
    if not tables:
        raise ValueError("No CREATE TABLE statements could be found in this .sql file.")

    # Detect dialect hints in DDL
    is_pg_ddl = bool(re.search(r"\b(SERIAL|BIGSERIAL|JSONB|TIMESTAMPTZ|BYTEA|UUID|BOOLEAN)\b|::", sql_text, re.IGNORECASE))
    dialect = "PostgreSQL" if is_pg_ddl else "SQLite"

    # Materialize clean local SQLite tables so user queries execute without 'no such table' errors
    target_path = get_db_path(session_id)
    if target_path.exists():
        try:
            target_path.unlink()
        except Exception:
            pass

    conn = sqlite3.connect(str(target_path))
    cursor = conn.cursor()
    ddl_parts: List[str] = []
    total_cols = 0

    for tbl in tables:
        col_ddl_parts: List[str] = []
        sqlite_cols: List[str] = []
        for col in tbl.columns:
            total_cols += 1
            piece = f"    {col.name} {col.type}"
            if col.primary_key:
                piece += " PRIMARY KEY"
            elif col.not_null:
                piece += " NOT NULL"
            col_ddl_parts.append(piece)

            # Map PG types gently to SQLite storage affinity for local session
            sq_type = "INTEGER" if any(k in col.type for k in ("INT", "SERIAL", "BOOL")) else (
                "REAL" if any(k in col.type for k in ("REAL", "FLOAT", "DOUBLE", "NUMERIC", "DECIMAL")) else "TEXT"
            )
            sq_piece = f'"{col.name}" {sq_type}'
            if col.primary_key:
                sq_piece += " PRIMARY KEY"
            sqlite_cols.append(sq_piece)

        for fk in tbl.foreign_keys:
            col_ddl_parts.append(f"    FOREIGN KEY ({fk.from_column}) REFERENCES {fk.table}({fk.to_column})")

        ddl_parts.append(f"CREATE TABLE {tbl.name} (\n" + ",\n".join(col_ddl_parts) + "\n);")
        try:
            cursor.execute(f'CREATE TABLE IF NOT EXISTS "{tbl.name}" (' + ", ".join(sqlite_cols) + ");")
        except Exception:
            pass

    conn.commit()
    conn.close()

    return DatabaseSchema(
        db_id=session_id,
        database_type="sql",
        dialect=dialect,
        database_name=Path(filename).name,
        tables=tables,
        ddl_summary="\n\n".join(ddl_parts),
        table_count=len(tables),
        column_count=total_cols
    )


def convert_github_blob_to_raw(github_url: str) -> str:
    """
    Converts a GitHub file/blob URL into a raw.githubusercontent.com download URL.
    Examples:
      https://github.com/owner/repo/blob/main/data/sales.csv
      -> https://raw.githubusercontent.com/owner/repo/main/data/sales.csv
    """
    url = (github_url or "").strip()
    if not url:
        raise ValueError("GitHub URL cannot be empty.")

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Invalid URL format. Please provide a valid https://github.com/... URL.")

    host = parsed.netloc.lower()
    if host in ("raw.githubusercontent.com", "gist.githubusercontent.com"):
        return url

    if host in ("github.com", "www.github.com"):
        parts = [p for p in parsed.path.split("/") if p]
        # Format: /owner/repo/blob/branch/path/to/file
        if len(parts) >= 5 and parts[2] in ("blob", "raw"):
            owner, repo, _, branch = parts[0], parts[1], parts[2], parts[3]
            file_path = "/".join(parts[4:])
            return f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{file_path}"
        raise ValueError(
            "Unsupported GitHub URL path. Expected format: https://github.com/<owner>/<repo>/blob/<branch>/<path/to/file>"
        )

    raise ValueError("URL must point to github.com or raw.githubusercontent.com.")


async def fetch_schema_from_github(github_url: str, db_id: Optional[str] = None) -> DatabaseSchema:
    """
    Fetches a .csv, .sqlite/.db, or .sql DDL file from GitHub (converting blob URLs to raw URLs)
    and extracts ONLY schema metadata.
    """
    raw_url = convert_github_blob_to_raw(github_url)
    filename = Path(urlparse(raw_url).path).name or "github_schema"

    async with httpx.AsyncClient(follow_redirects=True, timeout=20.0) as client:
        resp = await client.get(raw_url)
        if resp.status_code != 200:
            raise ValueError(f"Failed to fetch file from GitHub (HTTP {resp.status_code}). Verify the file is public and the URL is valid.")
        file_bytes = resp.content

    if not file_bytes:
        raise ValueError("Fetched GitHub file is empty.")

    return extract_schema_from_upload(file_bytes, filename, db_id=db_id)


def extract_schema_from_upload(file_bytes: bytes, filename: str, db_id: Optional[str] = None) -> DatabaseSchema:
    """Dispatches to SQLite, CSV, or SQL DDL extractor based on file extension."""
    lower_name = filename.lower()
    if lower_name.endswith((".db", ".sqlite", ".sqlite3")):
        return extract_sqlite_schema(file_bytes, filename, db_id=db_id)
    elif lower_name.endswith((".csv", ".tsv")):
        return extract_csv_schema(file_bytes, filename, db_id=db_id)
    elif lower_name.endswith(".sql"):
        return extract_sql_ddl_schema(file_bytes, filename, db_id=db_id)
    else:
        try:
            return extract_sqlite_schema(file_bytes, filename, db_id=db_id)
        except Exception:
            return extract_csv_schema(file_bytes, filename, db_id=db_id)
