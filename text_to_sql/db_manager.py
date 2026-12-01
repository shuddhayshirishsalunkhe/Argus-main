import io
import os
import re
import csv
import time
import uuid
import sqlite3
from decimal import Decimal
from datetime import date, datetime
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

from backend import config
from text_to_sql.models import (
    QueryExecutionResult,
    DatabaseSchema,
    DatasetOverview,
    TableSummary,
    OverviewChart,
)

if os.environ.get("VERCEL"):
    SESSIONS_DIR = Path("/tmp/text_to_sql_sessions")
else:
    SESSIONS_DIR = config.BASE_DIR / "data" / "text_to_sql_sessions"
SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

# Ephemeral in-memory session store for PostgreSQL URIs.
# Credentials NEVER touch disk, logs, schema payloads, or the LLM.
_PG_EPHEMERAL_SESSIONS: Dict[str, str] = {}

_FORBIDDEN_SQL_KEYWORDS = (
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "CREATE",
    "REPLACE",
    "GRANT",
    "REVOKE",
    "PRAGMA",
    "ATTACH",
    "DETACH",
    "COPY",
    "CALL",
    "EXEC",
    "EXECUTE",
    "MERGE",
    "VACUUM",
    "REINDEX",
)


def normalize_postgres_uri(connection_uri: str) -> str:
    """Normalizes PostgreSQL connection URI to use the psycopg3 SQLAlchemy driver."""
    uri = (connection_uri or "").strip()
    if not uri:
        raise ValueError("PostgreSQL connection URI cannot be empty.")
    if uri.startswith("postgres://"):
        return "postgresql+psycopg://" + uri[len("postgres://"):]
    if uri.startswith("postgresql://"):
        return "postgresql+psycopg://" + uri[len("postgresql://"):]
    if uri.startswith("postgresql+psycopg://"):
        return uri
    raise ValueError("Invalid PostgreSQL URI. Expected scheme postgresql:// or postgres://.")


def get_safe_postgres_display_name(connection_uri: str) -> str:
    """Extracts a credential-free display name (host/dbname) for UI badges only."""
    try:
        parsed = urlparse(connection_uri.strip())
        host = parsed.hostname or "postgres"
        db_name = parsed.path.lstrip("/") or "database"
        return f"{db_name}@{host}"
    except Exception:
        return "postgres_db"


def mask_credentials_in_error(error_msg: str) -> str:
    """Redacts any embedded URI credentials before returning an error message."""
    return re.sub(r"://[^:@\s]+:[^@\s]+@", "://***:***@", str(error_msg))


def register_postgres_session(connection_uri: str, db_id: Optional[str] = None) -> str:
    """Stores a normalized PostgreSQL connection URI strictly in ephemeral RAM."""
    normalized = normalize_postgres_uri(connection_uri)
    session_id = db_id or f"pg_{uuid.uuid4().hex[:8]}"
    _PG_EPHEMERAL_SESSIONS[session_id] = normalized
    return session_id


def get_postgres_engine(db_id: str) -> Engine:
    """Creates a SQLAlchemy engine for an ephemeral PostgreSQL session."""
    uri = _PG_EPHEMERAL_SESSIONS.get(db_id)
    if not uri:
        raise ValueError("PostgreSQL session expired or not found. Please reconnect in Section 1.")
    return create_engine(uri, pool_pre_ping=True, connect_args={"connect_timeout": 10})


def _validate_readonly_select(sql_query: str) -> Optional[str]:
    """
    Validates that the SQL query is strictly a single read-only SELECT (or WITH ... SELECT) statement.
    Returns an error reason if unsafe, or None if valid.
    """
    clean_sql = (sql_query or "").strip().rstrip(";").strip()
    if not clean_sql:
        return "Execution blocked: SQL query is empty."

    # Block stacked/multi-statement queries (any internal semicolon outside string literals)
    stripped_strings = re.sub(r"'([^']|'')*'", "''", clean_sql)
    stripped_strings = re.sub(r'"([^"]|"")*"', '""', stripped_strings)
    if ";" in stripped_strings:
        return "Execution blocked: multiple SQL statements are not permitted."

    upper_stripped = stripped_strings.upper().lstrip()
    if not (upper_stripped.startswith("SELECT") or upper_stripped.startswith("WITH")):
        return "Execution blocked: only read-only SELECT statements are permitted."

    for kw in _FORBIDDEN_SQL_KEYWORDS:
        if re.search(rf"\b{kw}\b", upper_stripped):
            return f"Execution blocked: query contains forbidden statement ({kw}). Only SELECT statements are permitted."

    return None


def get_db_path(db_id: str) -> Path:
    safe_id = re.sub(r"[^\w\-]", "_", db_id)
    return SESSIONS_DIR / f"{safe_id}.db"


def store_sqlite_db(file_bytes: bytes, db_id: str) -> Path:
    """Stores uploaded SQLite database file on disk for query execution."""
    target_path = get_db_path(db_id)
    with open(target_path, "wb") as f:
        f.write(file_bytes)
    return target_path


def store_csv_as_sqlite(file_bytes: bytes, filename: str, db_id: str) -> Tuple[Path, str]:
    """
    Ingests a CSV file into a local SQLite database for query execution.
    Creates a table named after the CSV filename, casts columns appropriately,
    and inserts all rows.
    """
    target_path = get_db_path(db_id)
    if target_path.exists():
        try:
            target_path.unlink()
        except Exception:
            pass

    text_content = file_bytes.decode("utf-8", errors="replace")
    reader = csv.reader(io.StringIO(text_content))

    try:
        header = next(reader)
    except StopIteration:
        header = []

    raw_tbl_name = Path(filename).stem
    table_name = re.sub(r"[^\w]", "_", raw_tbl_name.strip())
    if not table_name or table_name[0].isdigit():
        table_name = f"tbl_{table_name}"

    clean_cols = [
        re.sub(r"[^\w]", "_", col.strip()) if col.strip() else f"col_{i+1}"
        for i, col in enumerate(header)
    ]

    all_rows = list(reader)

    # Simple type inference per column
    col_types = []
    for col_idx in range(len(clean_cols)):
        is_int = True
        is_real = True
        has_val = False
        for row in all_rows[:50]:
            if col_idx < len(row):
                val = row[col_idx].strip()
                if not val:
                    continue
                has_val = True
                if not re.match(r"^-?\d+$", val):
                    is_int = False
                if not re.match(r"^-?\d+(\.\d+)?$", val):
                    is_real = False

        if has_val and is_int:
            col_types.append("INTEGER")
        elif has_val and is_real:
            col_types.append("REAL")
        else:
            col_types.append("TEXT")

    conn = sqlite3.connect(str(target_path))
    cursor = conn.cursor()

    col_defs = ", ".join(f'"{col}" {col_types[i]}' for i, col in enumerate(clean_cols))
    cursor.execute(f'CREATE TABLE "{table_name}" ({col_defs});')

    if all_rows:
        placeholders = ", ".join(["?"] * len(clean_cols))
        insert_sql = f'INSERT INTO "{table_name}" VALUES ({placeholders})'
        batch = []
        for r in all_rows:
            padded_row = list(r) + [""] * (len(clean_cols) - len(r))
            padded_row = padded_row[:len(clean_cols)]
            typed_row = []
            for i, val in enumerate(padded_row):
                val_s = str(val).strip()
                if not val_s:
                    typed_row.append(None)
                elif col_types[i] == "INTEGER":
                    try:
                        typed_row.append(int(val_s))
                    except ValueError:
                        typed_row.append(val_s)
                elif col_types[i] == "REAL":
                    try:
                        typed_row.append(float(val_s))
                    except ValueError:
                        typed_row.append(val_s)
                else:
                    typed_row.append(val_s)
            batch.append(typed_row)

        cursor.executemany(insert_sql, batch)
        conn.commit()

    conn.close()
    return target_path, table_name


def init_sample_database(db_id: str = "ecommerce_sample") -> Path:
    """
    Creates and seeds a comprehensive, realistic multi-table SQLite database
    containing Customers, Orders, and Products for immediate live queries.
    """
    target_path = get_db_path(db_id)
    conn = sqlite3.connect(str(target_path))
    cursor = conn.cursor()

    # Create tables
    cursor.execute("DROP TABLE IF EXISTS orders;")
    cursor.execute("DROP TABLE IF EXISTS products;")
    cursor.execute("DROP TABLE IF EXISTS customers;")

    cursor.execute("""
    CREATE TABLE customers (
        customer_id INTEGER PRIMARY KEY,
        full_name TEXT NOT NULL,
        email TEXT NOT NULL,
        total_spend REAL,
        order_count INTEGER,
        status TEXT,
        country TEXT,
        created_at DATE
    );
    """)

    cursor.execute("""
    CREATE TABLE orders (
        order_id INTEGER PRIMARY KEY,
        customer_id INTEGER NOT NULL,
        order_date DATE,
        order_amount REAL,
        order_status TEXT,
        payment_method TEXT,
        FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
    );
    """)

    cursor.execute("""
    CREATE TABLE products (
        product_id INTEGER PRIMARY KEY,
        product_name TEXT NOT NULL,
        category TEXT,
        price REAL,
        stock_quantity INTEGER,
        rating REAL
    );
    """)

    # Populate Customers
    customers_data = [
        (1, "Alice Morgan", "alice.morgan@cloudtech.io", 4250.50, 18, "ACTIVE", "US", "2024-01-15"),
        (2, "Brian Vance", "brian.vance@enterprise.co.uk", 3890.00, 12, "ACTIVE", "UK", "2024-02-10"),
        (3, "Carlos Mendez", "carlos.m@globalnet.es", 2950.25, 24, "ACTIVE", "ES", "2024-03-01"),
        (4, "Diana Prince", "diana.p@themyscira.gov", 5120.00, 9, "ACTIVE", "US", "2023-11-20"),
        (5, "Evan Wright", "evan.wright@fintech.de", 1200.75, 4, "INACTIVE", "DE", "2024-04-12"),
        (6, "Fiona Gallagher", "fiona.g@southside.org", 850.00, 6, "ACTIVE", "US", "2024-05-18"),
        (7, "George Clark", "gclark@torontocorp.ca", 3400.10, 15, "ACTIVE", "CA", "2023-09-05"),
        (8, "Hannah Abbott", "hannah.a@hufflepuff.edu", 670.30, 3, "INACTIVE", "UK", "2024-06-22"),
        (9, "Ian Malcolm", "ian.m@ingen.com", 4800.00, 14, "ACTIVE", "US", "2023-08-14"),
        (10, "Julia Roberts", "j.roberts@hollywood.net", 3100.80, 11, "ACTIVE", "US", "2024-01-29"),
        (11, "Kenji Sato", "kenji.sato@tokyo-dev.jp", 2650.00, 8, "ACTIVE", "JP", "2024-02-17"),
        (12, "Laura Croft", "laura@relics-intl.co.uk", 4950.00, 16, "ACTIVE", "UK", "2023-10-30"),
    ]
    cursor.executemany("INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?, ?, ?)", customers_data)

    # Populate Orders
    orders_data = [
        (101, 1, "2025-01-10", 350.00, "COMPLETED", "Credit Card"),
        (102, 1, "2025-01-22", 1200.00, "COMPLETED", "Credit Card"),
        (103, 1, "2025-02-05", 850.50, "COMPLETED", "PayPal"),
        (104, 2, "2025-01-14", 1450.00, "COMPLETED", "Bank Transfer"),
        (105, 2, "2025-02-01", 980.00, "COMPLETED", "Credit Card"),
        (106, 3, "2025-01-08", 290.00, "COMPLETED", "Credit Card"),
        (107, 3, "2025-01-25", 640.25, "COMPLETED", "Credit Card"),
        (108, 4, "2025-01-18", 2600.00, "COMPLETED", "Stripe"),
        (109, 4, "2025-02-11", 2520.00, "COMPLETED", "Credit Card"),
        (110, 5, "2024-12-05", 450.00, "COMPLETED", "PayPal"),
        (111, 6, "2025-01-19", 220.00, "COMPLETED", "Credit Card"),
        (112, 7, "2025-01-30", 1100.00, "COMPLETED", "Bank Transfer"),
        (113, 7, "2025-02-14", 890.10, "COMPLETED", "Credit Card"),
        (114, 8, "2024-11-12", 340.30, "COMPLETED", "PayPal"),
        (115, 9, "2025-01-04", 1800.00, "COMPLETED", "Credit Card"),
        (116, 9, "2025-02-08", 1400.00, "COMPLETED", "Credit Card"),
        (117, 10, "2025-01-15", 950.80, "COMPLETED", "Credit Card"),
        (118, 11, "2025-01-28", 1300.00, "COMPLETED", "Credit Card"),
        (119, 12, "2025-01-09", 2100.00, "COMPLETED", "Credit Card"),
        (120, 12, "2025-02-15", 1450.00, "COMPLETED", "Credit Card"),
    ]
    cursor.executemany("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?)", orders_data)

    # Populate Products
    products_data = [
        (201, "Ultra HD Sentinel Monitor 32\"", "Electronics", 749.99, 45, 4.8),
        (202, "Mechanical RGB Cyber Keyboard", "Electronics", 129.99, 120, 4.6),
        (203, "Ergonomic Mesh Task Chair", "Furniture", 389.00, 30, 4.7),
        (204, "Noise-Cancelling Pro Headset", "Electronics", 249.50, 85, 4.9),
        (205, "Solid Walnut Standing Desk", "Furniture", 899.00, 15, 4.9),
        (206, "Titanium Espresso Machine", "Appliances", 640.00, 22, 4.5),
        (207, "Smart Air Purifier HEPA 13", "Appliances", 189.99, 60, 4.4),
        (208, "Argus Security Hardware Key", "Electronics", 59.99, 350, 4.9),
        (209, "Wireless Precision Trackball", "Electronics", 89.99, 95, 4.3),
        (210, "Ultra-Fast USB-C GaN Charger", "Accessories", 49.99, 210, 4.7),
        (211, "Anodized Aluminum Laptop Stand", "Accessories", 69.00, 140, 4.6),
        (212, "Cast Iron Kettle Signature 1.5L", "Appliances", 95.00, 40, 4.8),
    ]
    cursor.executemany("INSERT INTO products VALUES (?, ?, ?, ?, ?, ?)", products_data)

    conn.commit()
    conn.close()
    return target_path


def _format_execution_result(
    col_names: List[str],
    records: List[Any],
    execution_duration_ms: float
) -> QueryExecutionResult:
    """Formats SQLite or PostgreSQL query result rows cleanly into QueryExecutionResult."""
    is_single_metric = False
    metric_label = None
    metric_value = None

    if len(records) == 1 and len(col_names) == 1:
        is_single_metric = True
        metric_label = col_names[0].replace("_", " ").title()
        val = records[0][0]
        if isinstance(val, Decimal):
            val = float(val)
        if isinstance(val, float):
            metric_value = f"{val:,.2f}"
        elif isinstance(val, int):
            metric_value = f"{val:,}"
        else:
            metric_value = str(val) if val is not None else "0"

    formatted_rows = []
    for r in records[:500]:
        row_items = []
        for item in r:
            if isinstance(item, Decimal):
                row_items.append(round(float(item), 2))
            elif isinstance(item, float):
                row_items.append(round(item, 2))
            elif isinstance(item, (datetime, date)):
                row_items.append(item.isoformat())
            else:
                row_items.append(item)
        formatted_rows.append(row_items)

    return QueryExecutionResult(
        columns=col_names,
        rows=formatted_rows,
        row_count=len(records),
        execution_time_ms=execution_duration_ms,
        is_single_metric=is_single_metric,
        metric_label=metric_label,
        metric_value=metric_value,
        error=None
    )


def execute_postgres_query(db_id: str, sql_query: str) -> QueryExecutionResult:
    """
    Executes a generated SQL query against the ephemeral PostgreSQL session.
    Strictly enforces read-only safety:
    1. Rejects all non-SELECT statements before touching the database.
    2. Wraps query execution inside a `SET TRANSACTION READ ONLY` block.
    """
    validation_err = _validate_readonly_select(sql_query)
    if validation_err:
        return QueryExecutionResult(
            columns=[],
            rows=[],
            row_count=0,
            execution_time_ms=0.0,
            error=validation_err
        )

    clean_sql = sql_query.strip().rstrip(";")
    start_time = time.perf_counter()
    try:
        engine = get_postgres_engine(db_id)
        try:
            with engine.connect() as conn:
                with conn.begin():
                    conn.execute(text("SET TRANSACTION READ ONLY"))
                    result = conn.execute(text(clean_sql))
                    records = result.fetchall()
                    col_names = list(result.keys())
        finally:
            engine.dispose()

        execution_duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return _format_execution_result(col_names, records, execution_duration_ms)
    except Exception as e:
        execution_duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return QueryExecutionResult(
            columns=[],
            rows=[],
            row_count=0,
            execution_time_ms=execution_duration_ms,
            error=f"PostgreSQL Execution Error: {mask_credentials_in_error(str(e))}"
        )


def execute_sql_query(db_id: str, sql_query: str) -> QueryExecutionResult:
    """
    Executes a generated SQL query locally against SQLite or against an active
    ephemeral PostgreSQL read-only session.
    Enforces read-only safety, captures execution duration, formats rows, and
    identifies single-metric scalar results.
    """
    if db_id in _PG_EPHEMERAL_SESSIONS or db_id.startswith("pg_"):
        return execute_postgres_query(db_id, sql_query)

    validation_err = _validate_readonly_select(sql_query)
    if validation_err:
        return QueryExecutionResult(
            columns=[],
            rows=[],
            row_count=0,
            execution_time_ms=0.0,
            error=validation_err
        )

    target_path = get_db_path(db_id)
    if not target_path.exists():
        # Fallback to ecommerce_sample if specific session db is not found
        sample_path = get_db_path("ecommerce_sample")
        if sample_path.exists():
            target_path = sample_path
        else:
            target_path = init_sample_database("ecommerce_sample")

    clean_sql = sql_query.strip().rstrip(";")
    start_time = time.perf_counter()
    try:
        conn = sqlite3.connect(f"file:{target_path}?mode=ro", uri=True)
        cursor = conn.cursor()
        cursor.execute(clean_sql)
        records = cursor.fetchall()
        col_names = [desc[0] for desc in cursor.description] if cursor.description else []
        conn.close()

        execution_duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return _format_execution_result(col_names, records, execution_duration_ms)

    except Exception as e:
        execution_duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return QueryExecutionResult(
            columns=[],
            rows=[],
            row_count=0,
            execution_time_ms=execution_duration_ms,
            error=f"SQLite Execution Error: {str(e)}"
        )


def _build_overview_from_runner(schema: DatabaseSchema, run_query: Any) -> DatasetOverview:
    """Builds local DatasetOverview & summary charts using a read-only query runner."""
    tables_summary: List[TableSummary] = []
    total_rows = 0

    for table in schema.tables:
        col_names = [c.name for c in table.columns]
        row_cnt = 0
        try:
            rows = run_query(f'SELECT COUNT(*) FROM "{table.name}";')
            if rows:
                row_cnt = int(rows[0][0])
        except Exception:
            row_cnt = 0
        total_rows += row_cnt
        tables_summary.append(TableSummary(
            table_name=table.name,
            row_count=row_cnt,
            column_count=len(col_names),
            columns=col_names
        ))

    overview_charts: List[OverviewChart] = []
    insights: List[str] = [
        f"Database contains {len(schema.tables)} table(s) with {total_rows} total record(s)."
    ]

    # 1. Specialized handling for sample e-commerce database for instant rich graphs
    if any(t.name.lower() == "products" for t in schema.tables) and any(t.name.lower() == "customers" for t in schema.tables):
        try:
            cat_rows = run_query("SELECT category, COUNT(*) as cnt FROM products GROUP BY category ORDER BY cnt DESC;")
            if cat_rows:
                labels = [str(r[0]) for r in cat_rows]
                vals = [float(r[1]) for r in cat_rows]
                overview_charts.append(OverviewChart(
                    chart_id="overview_prod_categories",
                    title="Products Distribution by Category",
                    chart_type="pie",
                    table_name="products",
                    labels=labels,
                    values=vals,
                    label_column="category",
                    value_column="count",
                    description="Inventory breakdown across commercial product categories."
                ))
                insights.append(f"Top product category is '{labels[0]}' ({int(vals[0])} items).")
        except Exception:
            pass

        try:
            cust_rows = run_query("SELECT full_name, total_spend FROM customers ORDER BY total_spend DESC LIMIT 6;")
            if cust_rows:
                labels = [str(r[0]) for r in cust_rows]
                vals = [float(r[1]) for r in cust_rows]
                overview_charts.append(OverviewChart(
                    chart_id="overview_top_customers",
                    title="Top Customers by Lifetime Spend ($)",
                    chart_type="bar",
                    table_name="customers",
                    labels=labels,
                    values=vals,
                    label_column="full_name",
                    value_column="total_spend",
                    description="Top 6 highest cumulative spend customers."
                ))
                insights.append(f"Top customer by lifetime spend is {labels[0]} (${vals[0]:,.2f}).")
        except Exception:
            pass

    # 2. General schema analysis for arbitrary SQLite / CSV / PostgreSQL databases
    if len(overview_charts) < 2:
        for table in schema.tables:
            if len(overview_charts) >= 2:
                break
            text_cols = [
                c.name for c in table.columns
                if any(tok in c.type.upper() for tok in ("TEXT", "CHAR", "STRING", "VARCHAR"))
            ]
            num_cols = [
                c.name for c in table.columns
                if any(tok in c.type.upper() for tok in ("INT", "REAL", "FLOAT", "NUMERIC", "DECIMAL", "DOUBLE"))
            ]

            for col in text_cols:
                if len(overview_charts) >= 2:
                    break
                if any(k in col.lower() for k in ("id", "url", "link", "email", "secret", "password", "hash", "ssn", "phone")):
                    continue
                try:
                    rows = run_query(
                        f'SELECT "{col}", COUNT(*) as cnt FROM "{table.name}" '
                        f'WHERE "{col}" IS NOT NULL AND CAST("{col}" AS TEXT) != \'\' '
                        f'GROUP BY "{col}" ORDER BY cnt DESC LIMIT 8;'
                    )
                    if len(rows) >= 2 and all(r[0] is not None for r in rows):
                        labels = [str(r[0]) for r in rows]
                        vals = [float(r[1]) for r in rows]
                        overview_charts.append(OverviewChart(
                            chart_id=f"overview_{table.name}_{col}",
                            title=f"{table.name.title()}: Distribution by {col.replace('_', ' ').title()}",
                            chart_type="pie" if len(rows) <= 5 else "bar",
                            table_name=table.name,
                            labels=labels,
                            values=vals,
                            label_column=col,
                            value_column="count",
                            description=f"Frequency breakdown for column '{col}' in '{table.name}'."
                        ))
                        insights.append(f"Most frequent '{col}' is '{labels[0]}' ({int(vals[0])} records).")
                        break
                except Exception:
                    continue

            if len(overview_charts) < 2 and num_cols:
                num_col = next((c for c in num_cols if not any(k in c.lower() for k in ("id", "key", "zip", "code"))), num_cols[0])
                name_col = next((c for c in text_cols if any(k in c.lower() for k in ("name", "title", "label", "city", "country", "category"))), None)

                if name_col:
                    try:
                        rows = run_query(
                            f'SELECT "{name_col}", "{num_col}" FROM "{table.name}" '
                            f'WHERE "{num_col}" IS NOT NULL ORDER BY "{num_col}" DESC LIMIT 6;'
                        )
                        if rows:
                            labels = [str(r[0]) for r in rows]
                            vals = [float(r[1]) for r in rows]
                            overview_charts.append(OverviewChart(
                                chart_id=f"overview_{table.name}_{num_col}",
                                title=f"Top {table.name.title()} by {num_col.replace('_', ' ').title()}",
                                chart_type="bar",
                                table_name=table.name,
                                labels=labels,
                                values=vals,
                                label_column=name_col,
                                value_column=num_col,
                                description=f"Top records ranked by '{num_col}'."
                            ))
                            insights.append(f"Highest '{num_col}' is {labels[0]} ({vals[0]:,.2f}).")
                    except Exception:
                        pass

    # 3. Fallback table row counts chart if needed
    if not overview_charts and len(tables_summary) > 1:
        labels = [t.table_name for t in tables_summary]
        vals = [float(t.row_count) for t in tables_summary]
        overview_charts.append(OverviewChart(
            chart_id="overview_table_counts",
            title="Records per Table",
            chart_type="bar",
            table_name="schema",
            labels=labels,
            values=vals,
            label_column="table",
            value_column="rows",
            description="Comparison of row counts across all discovered tables."
        ))

    return DatasetOverview(
        total_tables=len(schema.tables),
        total_rows=total_rows,
        tables_summary=tables_summary,
        overview_charts=overview_charts[:2],
        insights=insights
    )


def generate_dataset_overview(db_id: str, schema: DatabaseSchema) -> DatasetOverview:
    """
    Scans the database locally to immediately compute row counts and generate
    1 or 2 high-signal visual overview graphs summarizing the largest categorical
    or numeric columns so the user instantly sees a visual representation of their
    entire database before even asking a question.
    CRITICAL PRIVACY GUARANTEE: Zero row data is transmitted to the LLM.
    """
    if db_id in _PG_EPHEMERAL_SESSIONS or db_id.startswith("pg_"):
        try:
            engine = get_postgres_engine(db_id)
            try:
                with engine.connect() as conn:
                    with conn.begin():
                        conn.execute(text("SET TRANSACTION READ ONLY"))
                        return _build_overview_from_runner(
                            schema,
                            lambda q: conn.execute(text(q)).fetchall()
                        )
            finally:
                engine.dispose()
        except Exception:
            return DatasetOverview(
                total_tables=len(schema.tables),
                total_rows=0,
                tables_summary=[],
                overview_charts=[],
                insights=["Read-only PostgreSQL schema loaded successfully."]
            )

    target_path = get_db_path(db_id)
    if not target_path.exists():
        if db_id == "ecommerce_sample":
            target_path = init_sample_database("ecommerce_sample")
        else:
            return DatasetOverview(
                total_tables=len(schema.tables),
                total_rows=0,
                tables_summary=[],
                overview_charts=[],
                insights=["Database session ready for queries."]
            )

    conn = sqlite3.connect(f"file:{target_path}?mode=ro", uri=True)
    cursor = conn.cursor()
    try:
        return _build_overview_from_runner(
            schema,
            lambda q: cursor.execute(q).fetchall()
        )
    finally:
        conn.close()
