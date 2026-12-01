import io
import sqlite3
import pytest
from starlette.testclient import TestClient

from backend.app import app
from text_to_sql.schema_extractor import (
    extract_sqlite_schema,
    extract_csv_schema,
    extract_schema_from_upload,
)
from text_to_sql.sample_db import get_sample_ecommerce_schema
from text_to_sql.engine import text_to_sql_engine
from text_to_sql.db_manager import execute_sql_query, init_sample_database
from text_to_sql.models import (
    DatabaseSchema,
    GenerateSqlRequest,
    RefineSqlRequest,
)


@pytest.fixture
def client():
    return TestClient(app)


# ==================== 1. SCHEMA EXTRACTION & SECURITY TESTS ====================

def test_sqlite_schema_extraction_and_security(tmp_path):
    """
    Guarantees that SQLite schema extraction extracts ONLY table and column metadata,
    and NEVER transmits actual row data to the LLM schema summary.
    """
    db_file = tmp_path / "test_company.db"
    conn = sqlite3.connect(str(db_file))
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE employees (
        emp_id INTEGER PRIMARY KEY,
        full_name TEXT NOT NULL,
        salary REAL,
        secret_ssn TEXT,
        password_hash TEXT
    );
    """)

    cur.execute("""
    CREATE TABLE departments (
        dept_id INTEGER PRIMARY KEY,
        dept_name TEXT NOT NULL
    );
    """)

    cur.execute(
        "INSERT INTO employees VALUES (1, 'Alice Sensitive', 150000.0, '999-00-1111', 'sha256$super_secret_pw_alice');"
    )
    cur.execute(
        "INSERT INTO employees VALUES (2, 'Bob Private', 120000.0, '888-22-3333', 'sha256$super_secret_pw_bob');"
    )
    conn.commit()
    conn.close()

    with open(db_file, "rb") as f:
        file_bytes = f.read()

    schema = extract_sqlite_schema(file_bytes, "test_company.db")

    assert schema.database_type == "sqlite"
    assert schema.table_count == 2
    assert schema.column_count == 7

    emp_table = next(t for t in schema.tables if t.name == "employees")
    col_names = [c.name for c in emp_table.columns]
    assert "emp_id" in col_names
    assert "full_name" in col_names
    assert "salary" in col_names
    assert "secret_ssn" in col_names
    assert "password_hash" in col_names

    # CRITICAL SECURITY VERIFICATION:
    # No row record data must EVER appear in the extracted DDL or schema representation!
    serialized_schema = schema.model_dump_json()
    assert "Alice Sensitive" not in serialized_schema
    assert "Bob Private" not in serialized_schema
    assert "999-00-1111" not in serialized_schema
    assert "888-22-3333" not in serialized_schema
    assert "super_secret_pw_alice" not in serialized_schema
    assert "super_secret_pw_bob" not in serialized_schema
    assert "150000" not in serialized_schema


def test_csv_schema_extraction_and_security():
    """
    Guarantees that CSV schema extraction extracts column names and types,
    while completely excluding row values from the schema sent to AI.
    """
    csv_content = """customer_id,name,credit_card_secret,total_spend,signup_date
101,John Confidential,4111-2222-3333-4444,1240.50,2025-01-15
102,Jane TopSecret,5500-0000-1111-2222,890.25,2025-02-20
"""
    file_bytes = csv_content.encode("utf-8")

    schema = extract_csv_schema(file_bytes, "sensitive_customers.csv")

    assert schema.database_type == "csv"
    assert schema.table_count == 1
    assert len(schema.tables[0].columns) == 5

    cols = [c.name for c in schema.tables[0].columns]
    assert "customer_id" in cols
    assert "credit_card_secret" in cols
    assert "total_spend" in cols

    # CRITICAL SECURITY VERIFICATION:
    serialized = schema.model_dump_json()
    assert "John Confidential" not in serialized
    assert "Jane TopSecret" not in serialized
    assert "4111-2222-3333-4444" not in serialized
    assert "5500-0000-1111-2222" not in serialized
    assert "1240.50" not in serialized


# ==================== 2. LOCAL QUERY EXECUTION & ANSWER DISPLAY TESTS ====================

def test_local_query_execution_returns_real_rows():
    """
    Guarantees that the backend executes the generated SQL query locally
    against the database and returns actual result rows to the frontend.
    """
    init_sample_database("ecommerce_sample")
    sql = "SELECT customer_id, full_name, total_spend FROM customers ORDER BY total_spend DESC LIMIT 3;"
    
    result = execute_sql_query("ecommerce_sample", sql)

    assert result.error is None
    assert result.columns == ["customer_id", "full_name", "total_spend"]
    assert len(result.rows) == 3
    assert result.row_count == 3
    assert result.execution_time_ms >= 0.0
    assert result.is_single_metric is False
    # Top customer by spend in seeded sample data is Diana Prince (5120.00)
    assert result.rows[0][1] == "Diana Prince"
    assert result.rows[0][2] == 5120.00


def test_single_metric_scalar_result_detection():
    """
    Guarantees that when a query produces a single number (e.g. Total Sales),
    it is detected as is_single_metric=True with formatted metric_value.
    """
    init_sample_database("ecommerce_sample")
    sql = "SELECT SUM(order_amount) AS total_revenue FROM orders WHERE order_status = 'COMPLETED';"

    result = execute_sql_query("ecommerce_sample", sql)

    assert result.error is None
    assert result.is_single_metric is True
    assert result.metric_label == "Total Revenue"
    assert result.metric_value is not None
    assert float(result.metric_value.replace(",", "")) > 0


def test_query_execution_blocks_non_select():
    """
    Security check: ensures destructive or mutating SQL statements are rejected.
    """
    res = execute_sql_query("ecommerce_sample", "DROP TABLE customers;")
    assert res.error is not None
    assert "blocked" in res.error.lower()


# ==================== 3. CLARIFICATION & VISUALIZATION LOGIC TESTS ====================

@pytest.mark.asyncio
async def test_clarification_engine_detects_ambiguity():
    """
    When the query is ambiguous (e.g. 'best customer'),
    the engine must return is_ambiguous=True with clarification options.
    """
    schema = get_sample_ecommerce_schema()
    question = "Who is our best customer?"

    response = await text_to_sql_engine.evaluate_and_generate(
        schema=schema,
        question=question
    )

    assert response.is_ambiguous is True
    assert response.clarification_question is not None
    assert len(response.clarification_options) >= 2
    assert response.ambiguity_reason is not None
    assert response.visualization_recommendation.render_chart is False


@pytest.mark.asyncio
async def test_clarification_engine_resolves_and_recommends_chart():
    """
    When the user clarifies 'Highest Total Spend', the engine generates SQL
    and recommends a bar chart with proper X/Y axes.
    """
    schema = get_sample_ecommerce_schema()
    question = "Who is our best customer?"
    selected_clarification = "Highest Total Spend"

    response = await text_to_sql_engine.evaluate_and_generate(
        schema=schema,
        question=question,
        selected_clarification=selected_clarification
    )

    assert response.is_ambiguous is False
    assert response.sql_query is not None
    assert "total_spend DESC" in response.sql_query

    # Visualization recommendation check
    vis = response.visualization_recommendation
    assert vis is not None
    assert vis.render_chart is True
    assert vis.chart_type in ("bar", "column")
    assert vis.x_axis_column == "full_name"
    assert vis.y_axis_column == "total_spend"


@pytest.mark.asyncio
async def test_single_number_query_suppresses_chart():
    """
    When query asks for an unambiguous single metric (e.g. 'What is our total revenue from completed orders?'),
    the engine sets render_chart=False and generates scalar SQL.
    """
    schema = get_sample_ecommerce_schema()
    question = "What is our total revenue from completed orders?"

    response = await text_to_sql_engine.evaluate_and_generate(
        schema=schema,
        question=question
    )

    assert response.is_ambiguous is False
    assert response.status == "success"
    assert "SUM" in response.sql_query.upper() or "TOTAL" in response.sql_query.upper()
    assert response.visualization_recommendation.render_chart is False


# ==================== 4. NEW AI PIPELINE GUARDRAILS & PRE-ANALYSIS TESTS ====================

def test_automatic_database_overview_generated():
    """
    Guarantees requirement 1: Immediately upon loading or uploading a database,
    the backend scans the schema and generates a Dataset Overview with row counts
    and 1-2 visual overview graphs before the user asks any question.
    """
    schema = get_sample_ecommerce_schema("ecommerce_sample")
    ov = schema.dataset_overview

    assert ov is not None
    assert ov.total_tables == 3
    assert ov.total_rows == 44  # 12 customers + 20 orders + 12 products
    assert len(ov.tables_summary) == 3
    assert len(ov.overview_charts) >= 1

    chart0 = ov.overview_charts[0]
    assert chart0.chart_id == "overview_prod_categories"
    assert chart0.chart_type == "pie"
    assert len(chart0.labels) > 0
    assert len(chart0.values) > 0
    assert "Electronics" in chart0.labels

    chart1 = ov.overview_charts[1]
    assert chart1.chart_id == "overview_top_customers"
    assert chart1.chart_type == "bar"
    assert len(chart1.labels) > 0
    assert "Diana Prince" in chart1.labels


@pytest.mark.asyncio
async def test_irrelevant_question_guardrail():
    """
    Guarantees requirement 2: If the user's question is completely unrelated to the
    database schema (e.g. cars, weather, cooking), the engine returns status='irrelevant'
    with the exact error message requested.
    """
    schema = get_sample_ecommerce_schema()

    # Test 1: Completely unrelated subject (cars / sports cars)
    resp1 = await text_to_sql_engine.evaluate_and_generate(
        schema=schema,
        question="How fast is a Ferrari sports car in high gear?"
    )
    assert resp1.status == "irrelevant"
    assert resp1.is_ambiguous is False
    assert resp1.message == "This question is not valid or irrelevant to the uploaded database."
    assert resp1.sql_query is None

    # Test 2: Unrelated weather inquiry
    resp2 = await text_to_sql_engine.evaluate_and_generate(
        schema=schema,
        question="What is the weather forecast and temperature in Paris tomorrow?"
    )
    assert resp2.status == "irrelevant"
    assert resp2.message == "This question is not valid or irrelevant to the uploaded database."


@pytest.mark.asyncio
async def test_semantic_column_clarification_no_guessing():
    """
    Guarantees requirement: In Step 1, if question uses terms that don't match column names
    (e.g. 'revenue' when schema has 'total_spend' in customers and 'order_amount' in orders),
    the LLM must NOT write SQL or guess. It returns status='needs_column_clarification',
    ambiguous_term='revenue', and possible_columns.
    """
    schema = get_sample_ecommerce_schema()
    question = "What is our revenue?"

    response = await text_to_sql_engine.evaluate_and_generate(
        schema=schema,
        question=question
    )

    assert response.status == "needs_column_clarification"
    assert response.is_ambiguous is True
    assert response.is_perfect_match is False
    assert response.ambiguous_term == "revenue"
    assert "customers.total_spend" in response.possible_columns
    assert "orders.order_amount" in response.possible_columns
    assert ("Did you mean" in response.clarification_question or "revenue" in response.clarification_question)
    assert len(response.clarification_options) == 2
    # STRICT TWO-STEP ENFORCEMENT: Step 1 must NEVER write SQL
    assert response.sql_query is None
    assert response.execution_result is None


@pytest.mark.asyncio
async def test_semantic_column_clarification_resolved_execution():
    """
    Guarantees that once the user selects a semantic candidate column,
    the ambiguity is resolved and SQL is generated and executed accurately.
    """
    schema = get_sample_ecommerce_schema()

    # Clarify with total_spend
    resp = await text_to_sql_engine.evaluate_and_generate(
        schema=schema,
        question="What is our revenue?",
        selected_clarification="total_spend"
    )

    assert resp.status == "success"
    assert resp.is_ambiguous is False
    assert resp.sql_query is not None
    assert "total_spend" in resp.sql_query


# ==================== 5. ITERATIVE PROMPTING TESTS ====================

@pytest.mark.asyncio
async def test_iterative_prompt_refinement():
    schema = get_sample_ecommerce_schema()
    previous_sql = "SELECT customer_id, full_name, total_spend FROM customers ORDER BY total_spend DESC LIMIT 10;"

    refinement = await text_to_sql_engine.refine_sql(
        schema=schema,
        previous_sql=previous_sql,
        refinement_prompt="Order it by date descending instead"
    )

    assert refinement.sql_query is not None
    assert "ORDER BY" in refinement.sql_query.upper()
    assert ("date" in refinement.sql_query.lower() or "created" in refinement.sql_query.lower())
    assert "DESC" in refinement.sql_query.upper()
    assert refinement.visualization_recommendation is not None


# ==================== 5. FASTAPI HTTP ENDPOINT TESTS ====================

def test_http_text_to_sql_page_renders_with_chartjs_and_table(client):
    """Verifies that GET /text-to-sql includes Chart.js, data table, and metric cards."""
    resp = client.get("/text-to-sql")
    assert resp.status_code == 200
    html = resp.text

    assert "chart.umd.min.js" in html or "chart.js" in html.lower()
    assert "data-chart-canvas" in html
    assert "metric-card-container" in html
    assert "results-table" in html
    assert "Shuddhay Shirish Salunkhe" in html
    assert "tools-menu-btn" in html


def test_http_generate_sql_executes_and_returns_rows(client):
    """
    Verifies that POST /api/generate-sql executes the SQL query
    and returns actual result rows to the frontend.
    """
    schema = get_sample_ecommerce_schema().model_dump()
    payload = {
        "schema_info": schema,
        "question": "Show top products by rating",
        "selected_clarification": "Highest Customer Rating"
    }

    resp = client.post("/text-to-sql/api/generate-sql", json=payload)
    assert resp.status_code == 200
    data = resp.json()

    assert data["is_ambiguous"] is False
    assert data["sql_query"] is not None

    # Verify execution result rows
    exec_res = data["execution_result"]
    assert exec_res is not None
    assert len(exec_res["columns"]) > 0
    assert len(exec_res["rows"]) > 0
    assert exec_res["row_count"] > 0
    assert exec_res["execution_time_ms"] >= 0.0

    # Verify visualization recommendation
    vis = data["visualization_recommendation"]
    assert vis is not None
    assert vis["render_chart"] is True
    assert vis["chart_type"] == "bar"


def test_http_generate_sql_single_metric_execution(client):
    """
    Verifies that a scalar question returns is_single_metric=True,
    a formatted metric value, and render_chart=False.
    """
    schema = get_sample_ecommerce_schema().model_dump()
    payload = {
        "schema_info": schema,
        "question": "What is our total revenue from completed orders?"
    }

    resp = client.post("/text-to-sql/api/generate-sql", json=payload)
    assert resp.status_code == 200
    data = resp.json()

    exec_res = data["execution_result"]
    assert exec_res is not None
    assert exec_res["is_single_metric"] is True
    assert exec_res["metric_value"] is not None
    assert data["visualization_recommendation"]["render_chart"] is False


def test_http_irrelevant_question_guardrail(client):
    """Verifies that an irrelevant question triggers status='irrelevant' via HTTP API."""
    schema = get_sample_ecommerce_schema().model_dump()
    payload = {
        "schema_info": schema,
        "question": "How fast can a Ferrari sports car drive?"
    }

    resp = client.post("/text-to-sql/api/generate-sql", json=payload)
    assert resp.status_code == 200
    data = resp.json()

    assert data["status"] == "irrelevant"
    assert data["message"] == "This question is not valid or irrelevant to the uploaded database."
    assert data["sql_query"] is None
    assert data["execution_result"] is None


def test_http_semantic_column_clarification(client):
    """Verifies that ambiguous domain terminology triggers a 400-level Gatekeeper JSON response."""
    schema = get_sample_ecommerce_schema().model_dump()
    payload = {
        "schema_info": schema,
        "question": "What is our revenue?"
    }

    resp = client.post("/text-to-sql/api/generate-sql", json=payload)
    assert resp.status_code == 400
    data = resp.json()

    assert data["status"] == "needs_column_clarification"
    assert data["is_perfect_match"] is False
    assert "revenue" in data["ambiguous_terms"]
    assert "revenue" in data["candidate_columns"]
    assert "Did you mean" in data["clarification_question"]
    assert data.get("sql_query") is None
    assert data.get("execution_result") is None


@pytest.mark.asyncio
async def test_gatekeeper_pydantic_schema_and_execution():
    """
    Tests Requirement 1 & 2:
    ColumnMappingAnalysis Pydantic schema validation and gatekeeper output.
    """
    from text_to_sql.models import ColumnMappingAnalysis

    # 1. Direct model validation test
    analysis = ColumnMappingAnalysis(
        is_perfect_match=False,
        ambiguous_terms=["revenue"],
        candidate_columns={"revenue": ["Sales", "Profit"]}
    )
    assert analysis.is_perfect_match is False
    assert analysis.ambiguous_terms == ["revenue"]
    assert analysis.candidate_columns["revenue"] == ["Sales", "Profit"]

    # 2. Gatekeeper execution test
    schema = get_sample_ecommerce_schema()
    gatekeeper_res = await text_to_sql_engine.run_gatekeeper(schema, "What is our revenue?")
    assert isinstance(gatekeeper_res, ColumnMappingAnalysis)
    assert gatekeeper_res.is_perfect_match is False
    assert "revenue" in gatekeeper_res.ambiguous_terms
    assert "revenue" in gatekeeper_res.candidate_columns


def test_sql_execution_column_not_found_fallback(client):
    """
    Tests Requirement 4 (Fallback Rule):
    If SQL execution fails due to a 'no such column' error, automatically catches it,
    marks column as ambiguous, and triggers the clarification UI via 400 response.
    """
    from text_to_sql.router import _check_column_not_found_fallback
    from text_to_sql.models import QueryExecutionResult

    schema = get_sample_ecommerce_schema()
    fake_error_res = QueryExecutionResult(
        columns=[],
        rows=[],
        row_count=0,
        error="SQL Execution Error: no such column: unknown_rev"
    )

    fallback = _check_column_not_found_fallback(fake_error_res, schema)
    assert fallback is not None
    assert fallback.status == "needs_column_clarification"
    assert fallback.is_perfect_match is False
    assert "unknown_rev" in fallback.ambiguous_terms
    assert "unknown_rev" in fallback.candidate_columns
    assert "Did you mean" in fallback.clarification_question


def test_http_upload_csv_executes_query(client):
    """
    Verifies that uploading a CSV seeds a local table and can execute queries on it.
    """
    csv_data = "product_name,category,revenue\nLaptop,Electronics,1200\nPhone,Electronics,800\nDesk,Furniture,450\n"
    files = {"file": ("sales_summary.csv", io.BytesIO(csv_data.encode("utf-8")), "text/csv")}

    resp = client.post("/text-to-sql/api/upload-schema", files=files)
    assert resp.status_code == 200
    schema = resp.json()
    assert schema["db_id"] is not None

    # Now run a query against this uploaded CSV
    payload = {
        "schema_info": schema,
        "question": "List all records"
    }
    query_resp = client.post("/text-to-sql/api/generate-sql", json=payload)
    assert query_resp.status_code == 200
    q_data = query_resp.json()
    assert q_data["execution_result"] is not None
    assert q_data["execution_result"]["row_count"] == 3


def test_home_page_contains_tools_dropdown(client):
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text

    assert "tools-menu-btn" in html
    assert "tools-menu-dropdown" in html
    assert "/text-to-sql" in html

    required = [
        'auth-repo-container', 'auth-btn', 'repo-menu-dropdown',
        'github-pr-url-input', 'run-review-btn', 'review-results-container',
        'health-score-value', 'findings-list', 'Shuddhay Shirish Salunkhe',
        '<link rel="icon" type="image/png" href="/static/img/logo.png" />'
    ]
    for item in required:
        assert item in html, f"Missing required element: {item}"


@pytest.mark.asyncio
async def test_business_synonyms_never_flagged_as_irrelevant():
    """
    Guarantees requirement:
    'What was our total revenue last year?' must NOT be flagged as irrelevant.
    It MUST evaluate semantic intent FIRST and trigger column clarification for 'revenue'.
    """
    schema = get_sample_ecommerce_schema()
    question = "What was our total revenue last year?"

    # 1. Verify is_irrelevant_question returns False
    assert text_to_sql_engine.is_irrelevant_question(schema, question) is False

    # 2. Verify evaluate_and_generate triggers needs_column_clarification
    resp = await text_to_sql_engine.evaluate_and_generate(schema, question)
    assert resp.status == "needs_column_clarification"
    assert resp.ambiguous_term == "revenue"
    assert resp.is_perfect_match is False
    assert "Did you mean" in resp.clarification_question


def test_http_total_revenue_last_year_triggers_clarification(client):
    """
    Verifies that POST /text-to-sql/api/generate-sql with 'What was our total revenue last year?'
    returns HTTP 400 with candidate_columns and never flags as irrelevant.
    """
    schema = get_sample_ecommerce_schema().model_dump()
    payload = {
        "schema_info": schema,
        "question": "What was our total revenue last year?"
    }

    resp = client.post("/text-to-sql/api/generate-sql", json=payload)
    assert resp.status_code == 400
    data = resp.json()

    assert data["status"] == "needs_column_clarification"
    assert data["ambiguous_term"] == "revenue"
    assert "revenue" in data["candidate_columns"]
    assert "Did you mean" in data["clarification_question"]


# ==================== 6. MULTI-SOURCE & PRIVACY CONTROLS TESTS ====================

def test_github_blob_to_raw_conversion():
    """Verifies GitHub blob/raw URL conversion logic."""
    from text_to_sql.schema_extractor import convert_github_blob_to_raw

    blob_url = "https://github.com/octocat/Spoon-Knife/blob/main/data/sales.csv"
    expected_raw = "https://raw.githubusercontent.com/octocat/Spoon-Knife/main/data/sales.csv"
    assert convert_github_blob_to_raw(blob_url) == expected_raw

    # Already-raw URL passes through unchanged
    assert convert_github_blob_to_raw(expected_raw) == expected_raw


def test_sql_ddl_schema_extraction():
    """Verifies .sql DDL file parsing extracts tables, columns, PKs, FKs, and detects dialect."""
    from text_to_sql.schema_extractor import extract_sql_ddl_schema

    ddl_sql = """
    CREATE TABLE departments (
        dept_id SERIAL PRIMARY KEY,
        dept_name VARCHAR(100) NOT NULL
    );

    CREATE TABLE employees (
        emp_id BIGSERIAL PRIMARY KEY,
        full_name TEXT NOT NULL,
        salary NUMERIC(10, 2),
        dept_id INTEGER,
        FOREIGN KEY (dept_id) REFERENCES departments(dept_id)
    );
    """
    schema = extract_sql_ddl_schema(ddl_sql.encode("utf-8"), "company_schema.sql")

    assert schema.database_type == "sql"
    assert schema.dialect == "PostgreSQL"
    assert schema.table_count == 2
    assert schema.column_count == 6

    emp_tbl = next(t for t in schema.tables if t.name == "employees")
    assert any(c.name == "salary" and "NUMERIC" in c.type for c in emp_tbl.columns)
    assert len(emp_tbl.foreign_keys) == 1
    assert emp_tbl.foreign_keys[0].table == "departments"


def test_http_github_schema_endpoint(client, monkeypatch):
    """Verifies POST /text-to-sql/api/github-schema converts blob URL and extracts CSV schema."""
    import httpx

    csv_body = b"order_id,product,amount\n1,Widget,25.5\n2,Gadget,40.0\n"
    captured_urls = []

    class DummyResponse:
        status_code = 200
        content = csv_body

    class DummyAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url):
            captured_urls.append(url)
            return DummyResponse()

    monkeypatch.setattr(httpx, "AsyncClient", DummyAsyncClient)

    resp = client.post(
        "/text-to-sql/api/github-schema",
        json={"github_url": "https://github.com/acme/analytics/blob/main/sales_data.csv"}
    )
    assert resp.status_code == 200
    data = resp.json()

    assert captured_urls == ["https://raw.githubusercontent.com/acme/analytics/main/sales_data.csv"]
    assert data["database_type"] == "csv"
    assert data["dialect"] == "SQLite"
    assert data["table_count"] == 1
    assert data["column_count"] == 3
    assert data["dataset_overview"]["total_rows"] == 2


def test_postgres_ephemeral_inspection_and_readonly_execution(client, monkeypatch):
    """
    Verifies:
    1. PostgreSQL URI credentials are kept strictly in ephemeral RAM, never in DatabaseSchema.
    2. SQLAlchemy inspect() extracts metadata only.
    3. Generated PostgreSQL queries wrap execution inside SET TRANSACTION READ ONLY.
    4. Non-SELECT statements are rejected before touching the database.
    """
    from unittest.mock import MagicMock
    from text_to_sql import db_manager, schema_extractor

    executed_statements = []

    class FakeResult:
        def fetchall(self):
            return [(1, "Widget", 99.5)]

        def keys(self):
            return ["id", "name", "price"]

    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def begin(self):
            return self

        def execute(self, stmt):
            executed_statements.append(str(stmt))
            return FakeResult()

    class FakeEngine:
        def connect(self):
            return FakeConn()

        def dispose(self):
            pass

    class FakeInspector:
        def get_table_names(self):
            return ["products"]

        def get_columns(self, tbl):
            return [
                {"name": "id", "type": "INTEGER", "nullable": False},
                {"name": "name", "type": "VARCHAR(100)", "nullable": False},
                {"name": "price", "type": "NUMERIC(10,2)", "nullable": True},
            ]

        def get_pk_constraint(self, tbl):
            return {"constrained_columns": ["id"]}

        def get_foreign_keys(self, tbl):
            return []

    monkeypatch.setattr(db_manager, "create_engine", lambda *a, **kw: FakeEngine())
    monkeypatch.setattr(schema_extractor, "sa_inspect", lambda eng: FakeInspector())

    secret_uri = "postgresql://auditor:SuperSecretPass99@db.internal:5432/prod_sales"
    resp = client.post("/text-to-sql/api/connect-postgres", json={"connection_uri": secret_uri})
    assert resp.status_code == 200
    schema_data = resp.json()

    # Credentials must NEVER appear in DatabaseSchema JSON!
    serialized = resp.text
    assert "SuperSecretPass99" not in serialized
    assert "auditor" not in serialized
    assert schema_data["database_type"] == "postgresql"
    assert schema_data["dialect"] == "PostgreSQL"
    assert schema_data["database_name"] == "prod_sales@db.internal"
    assert schema_data["db_id"].startswith("pg_")

    db_id = schema_data["db_id"]
    executed_statements.clear()

    # Valid SELECT runs inside SET TRANSACTION READ ONLY
    exec_ok = db_manager.execute_sql_query(db_id, "SELECT id, name, price FROM products;")
    assert exec_ok.error is None
    assert exec_ok.row_count == 1
    assert executed_statements[0] == "SET TRANSACTION READ ONLY"
    assert "SELECT id, name, price FROM products" in executed_statements[1]

    # Non-SELECT mutations MUST be rejected
    for unsafe_sql in [
        "INSERT INTO products VALUES (2, 'X', 1.0);",
        "UPDATE products SET price = 0;",
        "DELETE FROM products;",
        "DROP TABLE products;",
        "ALTER TABLE products ADD COLUMN hack TEXT;",
        "SELECT * FROM products; DROP TABLE products;",
    ]:
        blocked = db_manager.execute_sql_query(db_id, unsafe_sql)
        assert blocked.error is not None
        assert "blocked" in blocked.error.lower()

    # Clean up ephemeral session
    db_manager._PG_EPHEMERAL_SESSIONS.pop(db_id, None)


@pytest.mark.asyncio
async def test_postgres_dialect_prompt_and_sql_generation():
    """Verifies engine dynamically switches dialect syntax for PostgreSQL schemas."""
    from text_to_sql.models import TableSchema, TableColumn

    pg_schema = DatabaseSchema(
        db_id="pg_test123",
        database_type="postgresql",
        dialect="PostgreSQL",
        database_name="prod_sales@localhost",
        tables=[
            TableSchema(
                name="orders",
                columns=[
                    TableColumn(name="order_id", type="INTEGER", primary_key=True),
                    TableColumn(name="order_date", type="TIMESTAMP"),
                    TableColumn(name="order_amount", type="NUMERIC"),
                    TableColumn(name="order_status", type="TEXT"),
                ]
            )
        ],
        table_count=1,
        column_count=4,
    )

    resp = await text_to_sql_engine.evaluate_and_generate(
        schema=pg_schema,
        question="Show recent orders",
        selected_clarification="Past 30 Days"
    )
    assert resp.status == "success"
    assert "CURRENT_DATE - INTERVAL '30 days'" in resp.sql_query


def test_http_page_contains_multisource_tabs_and_privacy_controls(client):
    """Verifies Section 1 renders 3-tab selector, selective schema checkboxes, AI payload inspector, and dialect badge."""
    resp = client.get("/text-to-sql")
    assert resp.status_code == 200
    html = resp.text

    expected_elements = [
        "tab-btn-upload",
        "tab-btn-postgres",
        "tab-btn-github",
        "pg-uri-input",
        "pg-connect-btn",
        "github-url-input",
        "github-fetch-btn",
        "inspect-payload-btn",
        "ai-payload-code-block",
        "sql-dialect-badge",
        "active-dialect-badge",
        "toggleTableSelection",
        "toggleColumnSelection",
        "getFilteredSchemaForAI",
    ]
    for el in expected_elements:
        assert el in html, f"Missing expected UI control: {el}"
