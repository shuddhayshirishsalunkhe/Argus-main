import os
import re
from pathlib import Path
from typing import Dict, Any, Optional
from fastapi import APIRouter, UploadFile, File, HTTPException, Request, Header
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from backend.db import database, history_db

from text_to_sql.models import (
    DatabaseSchema,
    PostgresConnectRequest,
    GithubSchemaRequest,
    ColumnMappingAnalysis,
    GenerateSqlRequest,
    GenerateSqlResponse,
    ClarificationOption,
    VisualizationRecommendation,
    QueryExecutionResult,
    RefineSqlRequest,
    RefineSqlResponse,
)
from text_to_sql.schema_extractor import (
    extract_schema_from_upload,
    extract_postgres_schema,
    fetch_schema_from_github,
)
from text_to_sql.sample_db import get_sample_ecommerce_schema
from text_to_sql.engine import text_to_sql_engine
from text_to_sql.db_manager import execute_sql_query, generate_dataset_overview, mask_credentials_in_error

# Resolve template directories
MODULE_DIR = Path(__file__).resolve().parent
ROOT_DIR = MODULE_DIR.parent
TEMPLATES_DIR = ROOT_DIR / "templates"
LOCAL_TEMPLATES_DIR = MODULE_DIR / "templates"

template_dirs = []
if TEMPLATES_DIR.exists():
    template_dirs.append(str(TEMPLATES_DIR))
if LOCAL_TEMPLATES_DIR.exists():
    template_dirs.append(str(LOCAL_TEMPLATES_DIR))

templates = Jinja2Templates(directory=template_dirs)

text_to_sql_router = APIRouter()


@text_to_sql_router.get("", response_class=HTMLResponse)
@text_to_sql_router.get("/", response_class=HTMLResponse)
async def serve_text_to_sql_page(request: Request):
    """Renders the Text-to-SQL with Clarification Engine interface."""
    return templates.TemplateResponse(
        request=request,
        name="text_to_sql.html",
        context={"title": "Text-to-SQL with Clarification Engine"}
    )


@text_to_sql_router.post("/api/upload-schema", response_model=DatabaseSchema)
async def upload_database_schema(file: UploadFile = File(...)):
    """
    Uploads a SQLite or CSV database file, seeds the local session store for query
    execution, and extracts ONLY table schema (table names, column names, data types)
    for the AI engine.
    SECURITY GUARANTEE: Absolutely zero row/record data is transmitted to the LLM.
    """
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file provided")

    contents = await file.read()
    if not contents:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    try:
        schema = extract_schema_from_upload(contents, file.filename)
        if not schema.tables:
            raise HTTPException(
                status_code=400,
                detail="No readable tables or columns could be discovered in this file."
            )
        schema.dataset_overview = generate_dataset_overview(schema.db_id, schema)
        return schema
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to extract database schema: {str(e)}")


@text_to_sql_router.post("/api/connect-postgres", response_model=DatabaseSchema)
async def connect_postgres_database(req: PostgresConnectRequest):
    """
    Ephemerally connects to a PostgreSQL database using SQLAlchemy inspect()
    to extract ONLY schema metadata (tables, columns, types, PKs, FKs).
    SECURITY GUARANTEE:
    - Connection URI is held strictly in ephemeral in-memory state (never persisted/logged/sent to LLM).
    - Zero row/record data is ever transmitted to Gemini.
    """
    if not req.connection_uri.strip():
        raise HTTPException(status_code=400, detail="PostgreSQL connection URI is required")

    try:
        schema = extract_postgres_schema(req.connection_uri)
        if not schema.tables:
            raise HTTPException(
                status_code=400,
                detail="Connected successfully, but no user tables were found in the PostgreSQL public schema."
            )
        schema.dataset_overview = generate_dataset_overview(schema.db_id, schema)
        return schema
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=mask_credentials_in_error(str(e)))


@text_to_sql_router.post("/api/github-schema", response_model=DatabaseSchema)
async def fetch_github_schema(req: GithubSchemaRequest):
    """
    Fetches a .csv, .sqlite/.db, or .sql DDL schema file from a GitHub URL
    (automatically converting blob URLs to raw URLs) and extracts ONLY schema metadata.
    """
    if not req.github_url.strip():
        raise HTTPException(status_code=400, detail="GitHub URL is required")

    try:
        schema = await fetch_schema_from_github(req.github_url)
        if not schema.tables:
            raise HTTPException(
                status_code=400,
                detail="No readable tables or columns could be discovered in this GitHub file."
            )
        schema.dataset_overview = generate_dataset_overview(schema.db_id, schema)
        return schema
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to load GitHub schema: {str(e)}")


@text_to_sql_router.get("/api/sample-schema", response_model=DatabaseSchema)
async def get_sample_schema():
    """Returns the pre-built multi-table e-commerce database schema and seeds sample data."""
    return get_sample_ecommerce_schema("ecommerce_sample")


def _check_column_not_found_fallback(exec_res: QueryExecutionResult, schema: DatabaseSchema) -> Optional[GenerateSqlResponse]:
    """
    Fallback Rule: If the LLM returns is_perfect_match: True but the subsequent SQL execution
    fails due to a "Column not found" / "no such column" / PostgreSQL "does not exist" error,
    automatically catch the SQL exception, mark the failed column as ambiguous, and trigger
    the clarification UI for that column.
    """
    if not exec_res or not exec_res.error:
        return None
    err = exec_res.error.lower()
    if "no such column" in err or "column not found" in err or ("column " in err and "does not exist" in err):
        match = re.search(r"no such column:\s*([^\s,;]+)", exec_res.error, re.IGNORECASE)
        if not match:
            match = re.search(r'column\s+"?([^\s",;]+)"?\s+does not exist', exec_res.error, re.IGNORECASE)
        failed_col = match.group(1).strip() if match else "column"
        clean_col = failed_col.split(".")[-1]
        all_cols_flat = [c.name for t in schema.tables for c in t.columns]
        candidates = [c for c in all_cols_flat if any(term in c.lower() for term in ["spend", "amount", "price", "sales", "revenue"])]
        if not candidates:
            candidates = all_cols_flat[:3]
        clean_candidates = [c.split(".")[-1] for c in candidates]
        col_names_str = " or ".join([f"[{c}]" for c in clean_candidates]) if clean_candidates else "[Option]"
        clarification_q = f"Did you mean {col_names_str}?"
        options = [
            ClarificationOption(
                id=f"col_fallback_{i+1}",
                label=col,
                description=f"Use column '{col}' instead of unknown '{clean_col}'"
            )
            for i, col in enumerate(candidates)
        ]
        return GenerateSqlResponse(
            status="needs_column_clarification",
            is_ambiguous=True,
            is_perfect_match=False,
            ambiguous_terms=[clean_col],
            ambiguous_term=clean_col,
            candidate_columns={clean_col: candidates},
            possible_columns=candidates,
            clarification_question=clarification_q,
            clarification_options=options,
            message=f"Column '{clean_col}' was not found in the database ({exec_res.error}). Please select a valid column.",
            ambiguity_reason=f"Column '{clean_col}' does not exist in the database schema.",
            visualization_recommendation=VisualizationRecommendation(
                render_chart=False,
                reason="Clarification required before visualization can be determined."
            )
        )
    return None


def _persist_text_to_sql_history(
    request: Request,
    authorization: Optional[str],
    question: str,
    schema_info: DatabaseSchema,
    sql_query: str,
    explanation: Optional[str],
    vis_rec: Optional[VisualizationRecommendation],
    exec_res: Optional[QueryExecutionResult],
    selected_clarification: Optional[str] = None,
    title: Optional[str] = None,
) -> bool:
    """Saves completed Text-to-SQL activity to UserHistory when user is signed in."""
    try:
        user = database.resolve_authenticated_user(request, authorization)
        if not user:
            return False
        uid = history_db.resolve_history_user_id(user)
        exec_meta = {
            "columns": exec_res.columns if exec_res else [],
            "row_count": exec_res.row_count if exec_res else 0,
            "is_single_metric": exec_res.is_single_metric if exec_res else False,
            "metric_label": exec_res.metric_label if exec_res else None,
            "metric_value": exec_res.metric_value if exec_res else None,
            "execution_time_ms": exec_res.execution_time_ms if exec_res else 0.0,
            "error": exec_res.error if exec_res else None,
            "preview_rows": (exec_res.rows[:25] if exec_res and exec_res.rows else []),
        }
        history_db.save_history_item(
            user_id=uid,
            tool_type=history_db.ToolType.TEXT_TO_SQL.value,
            title=title or question,
            input_payload={
                "question": question,
                "selected_clarification": selected_clarification,
                "dialect": schema_info.dialect,
                "database_name": schema_info.database_name,
                "database_type": schema_info.database_type,
                "tables": [t.name for t in schema_info.tables],
            },
            output_payload={
                "sql_query": sql_query,
                "explanation": explanation,
                "selected_clarification": selected_clarification,
                "visualization_recommendation": vis_rec.model_dump() if vis_rec else None,
                "execution_result_meta": exec_meta,
            },
        )
        return True
    except Exception as e:
        print(f"[History] Warning: could not persist Text-to-SQL history: {e}")
        return False


def _execute_and_persist_sql_response(
    request: Request,
    authorization: Optional[str],
    req: GenerateSqlRequest,
    response: GenerateSqlResponse,
):
    """Executes generated SQL locally, checks missing-column fallback, and saves history."""
    if response.status == "success" and response.sql_query:
        exec_res = execute_sql_query(req.schema_info.db_id, response.sql_query)
        response.execution_result = exec_res

        fallback_resp = _check_column_not_found_fallback(exec_res, req.schema_info)
        if fallback_resp:
            return JSONResponse(status_code=400, content=fallback_resp.model_dump())

        if exec_res.is_single_metric and response.visualization_recommendation:
            response.visualization_recommendation.render_chart = False
            response.visualization_recommendation.reason = "Single scalar metric displayed as a metric card."

        response.saved_to_history = _persist_text_to_sql_history(
            request=request,
            authorization=authorization,
            question=req.question,
            schema_info=req.schema_info,
            sql_query=response.sql_query,
            explanation=response.explanation,
            vis_rec=response.visualization_recommendation,
            exec_res=exec_res,
            selected_clarification=req.selected_clarification,
        )
    return response


@text_to_sql_router.post("/api/generate-sql")
async def generate_sql_from_question(
    req: GenerateSqlRequest,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    """
    Gatekeeper & Text-to-SQL Execution Route.
    Enforces strict Pydantic Gatekeeper pattern:
    - Step 1: Evaluates question against schema using ColumnMappingAnalysis.
      If is_perfect_match is False: Immediately returns 400 JSON containing candidate_columns.
    - Step 2: ONLY IF is_perfect_match is True (or after user clicks clarification button to resolve it):
      Proceeds to actual SQL generation, executes read-only, and auto-saves to UserHistory if signed in.
    """
    if not req.question.strip():
        raise HTTPException(status_code=400, detail="Question cannot be empty")
    if not req.schema_info or not req.schema_info.tables:
        raise HTTPException(status_code=400, detail="Database schema is missing or invalid")

    try:
        # Case 1: Ambiguity explicitly resolved by user clarification click
        if req.selected_clarification:
            response = await text_to_sql_engine.evaluate_and_generate(
                schema=req.schema_info,
                question=req.question,
                selected_clarification=req.selected_clarification,
                conversation_history=req.conversation_history
            )
            return _execute_and_persist_sql_response(request, authorization, req, response)

        # Case 2: Step 1 - The Gatekeeper (EVALUATES SEMANTIC INTENT FIRST)
        analysis: ColumnMappingAnalysis = await text_to_sql_engine.run_gatekeeper(
            schema=req.schema_info,
            question=req.question
        )

        if not analysis.is_perfect_match:
            clarification_resp = text_to_sql_engine.build_clarification_from_analysis(
                analysis,
                req.schema_info,
                req.question
            )
            return JSONResponse(status_code=400, content=clarification_resp.model_dump())

        # Case 3: Irrelevant Question Guardrail
        if text_to_sql_engine.is_irrelevant_question(req.schema_info, req.question):
            return GenerateSqlResponse(
                status="irrelevant",
                is_ambiguous=False,
                message="This question is not valid or irrelevant to the uploaded database.",
                explanation="This question is not valid or irrelevant to the uploaded database. Please ask questions relating to the tables and columns present in your database schema."
            )

        # ONLY IF is_perfect_match is True: Proceed to Step 2 SQL Generation
        response = await text_to_sql_engine.evaluate_and_generate(
            schema=req.schema_info,
            question=req.question,
            selected_clarification=None,
            conversation_history=req.conversation_history
        )
        return _execute_and_persist_sql_response(request, authorization, req, response)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Engine evaluation failed: {str(e)}")


@text_to_sql_router.post("/api/refine-sql", response_model=RefineSqlResponse)
async def refine_generated_sql(
    req: RefineSqlRequest,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    """
    Iteratively updates a previous SQL query using follow-up prompt instructions,
    executes the refined query, updates visualization, and auto-saves to UserHistory.
    """
    if not req.refinement_prompt.strip():
        raise HTTPException(status_code=400, detail="Refinement prompt cannot be empty")
    if not req.previous_sql.strip():
        raise HTTPException(status_code=400, detail="Previous SQL query is required for refinement")

    try:
        response = await text_to_sql_engine.refine_sql(
            schema=req.schema_info,
            previous_sql=req.previous_sql,
            refinement_prompt=req.refinement_prompt,
            original_question=req.original_question,
            conversation_history=req.conversation_history
        )

        if response.sql_query:
            exec_res = execute_sql_query(req.schema_info.db_id, response.sql_query)
            response.execution_result = exec_res

            if exec_res.is_single_metric and response.visualization_recommendation:
                response.visualization_recommendation.render_chart = False
                response.visualization_recommendation.reason = "Single scalar metric displayed as a metric card."

            base_q = req.original_question or "Refined SQL Query"
            response.saved_to_history = _persist_text_to_sql_history(
                request=request,
                authorization=authorization,
                question=base_q,
                schema_info=req.schema_info,
                sql_query=response.sql_query,
                explanation=response.explanation,
                vis_rec=response.visualization_recommendation,
                exec_res=exec_res,
                selected_clarification=req.refinement_prompt,
                title=f"{base_q} ({req.refinement_prompt})",
            )

        return response
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"SQL refinement failed: {str(e)}")
