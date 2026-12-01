from typing import List, Optional, Dict, Any, Union
from pydantic import BaseModel, Field


class ColumnMappingAnalysis(BaseModel):
    """
    Strict Pydantic Model for the Gatekeeper (Step 1).
    Enforces rigid vocabulary auditing before any SQL generation is attempted.
    """
    is_perfect_match: bool
    ambiguous_terms: List[str] = Field(default_factory=list)
    candidate_columns: Dict[str, List[str]] = Field(default_factory=dict)
    is_irrelevant: bool = False
    message: Optional[str] = None


class TableColumn(BaseModel):
    name: str
    type: str = "TEXT"
    primary_key: bool = False
    not_null: bool = False


class ForeignKey(BaseModel):
    table: str
    from_column: str
    to_column: str


class TableSchema(BaseModel):
    name: str
    columns: List[TableColumn] = Field(default_factory=list)
    foreign_keys: List[ForeignKey] = Field(default_factory=list)


class OverviewChart(BaseModel):
    chart_id: str
    title: str
    chart_type: str = "bar"  # 'bar', 'pie', 'doughnut', 'line'
    table_name: str
    labels: List[str] = Field(default_factory=list)
    values: List[float] = Field(default_factory=list)
    label_column: str = ""
    value_column: str = ""
    description: str = ""


class TableSummary(BaseModel):
    table_name: str
    row_count: int = 0
    column_count: int = 0
    columns: List[str] = Field(default_factory=list)


class DatasetOverview(BaseModel):
    total_tables: int = 0
    total_rows: int = 0
    tables_summary: List[TableSummary] = Field(default_factory=list)
    overview_charts: List[OverviewChart] = Field(default_factory=list)
    insights: List[str] = Field(default_factory=list)


class DatabaseSchema(BaseModel):
    db_id: str = "ecommerce_sample"
    database_type: str = "sqlite"  # 'sqlite', 'csv', 'postgresql', 'sql'
    dialect: str = "SQLite"  # 'SQLite' or 'PostgreSQL'
    database_name: str = "database"
    tables: List[TableSchema] = Field(default_factory=list)
    ddl_summary: str = ""
    table_count: int = 0
    column_count: int = 0
    dataset_overview: Optional[DatasetOverview] = None


class PostgresConnectRequest(BaseModel):
    connection_uri: str


class GithubSchemaRequest(BaseModel):
    github_url: str


class ClarificationOption(BaseModel):
    id: str
    label: str
    description: str
    sql_snippet: Optional[str] = None


class VisualizationRecommendation(BaseModel):
    render_chart: bool = False
    chart_type: Optional[str] = "bar"  # 'bar', 'line', 'pie', 'doughnut'
    title: Optional[str] = None
    x_axis_column: Optional[str] = None
    y_axis_column: Optional[str] = None
    reason: Optional[str] = None


class QueryExecutionResult(BaseModel):
    columns: List[str] = Field(default_factory=list)
    rows: List[List[Any]] = Field(default_factory=list)
    row_count: int = 0
    execution_time_ms: float = 0.0
    is_single_metric: bool = False
    metric_label: Optional[str] = None
    metric_value: Optional[Any] = None
    error: Optional[str] = None


class VisualIntent(BaseModel):
    operation: str = "SELECT"
    tables: List[str] = Field(default_factory=list)
    columns: List[str] = Field(default_factory=list)
    filters: List[str] = Field(default_factory=list)
    aggregations: List[str] = Field(default_factory=list)
    group_by: List[str] = Field(default_factory=list)
    order_by: Optional[str] = None
    limit: Optional[int] = None
    ambiguity_type: Optional[str] = None
    diagram_nodes: List[Dict[str, str]] = Field(default_factory=list)


class GenerateSqlRequest(BaseModel):
    schema_info: DatabaseSchema
    question: str
    selected_clarification: Optional[str] = None
    conversation_history: List[Dict[str, str]] = Field(default_factory=list)


class GenerateSqlResponse(BaseModel):
    status: str = "success"  # 'success', 'needs_column_clarification', 'needs_clarification', 'irrelevant', 'error'
    is_ambiguous: bool = False
    is_perfect_match: Optional[bool] = None
    ambiguous_terms: List[str] = Field(default_factory=list)
    ambiguous_term: Optional[str] = None  # e.g. 'revenue', 'clients', 'volume'
    candidate_columns: Union[Dict[str, List[str]], List[str]] = Field(default_factory=dict)
    possible_columns: List[str] = Field(default_factory=list)  # e.g. ['customers.total_spend', 'orders.order_amount']
    column_mapping_analysis: Optional[ColumnMappingAnalysis] = None
    clarification_question: Optional[str] = None
    clarification_options: List[ClarificationOption] = Field(default_factory=list)
    ambiguity_reason: Optional[str] = None
    reason: Optional[str] = None  # e.g. 'semantic_mapping', 'metric_ambiguity'
    message: Optional[str] = None  # for error / irrelevancy warnings
    sql_query: Optional[str] = None
    explanation: Optional[str] = None
    visual_intent: Optional[VisualIntent] = None
    visualization_recommendation: Optional[VisualizationRecommendation] = None
    execution_result: Optional[QueryExecutionResult] = None
    saved_to_history: bool = False


class RefineSqlRequest(BaseModel):
    schema_info: DatabaseSchema
    previous_sql: str
    refinement_prompt: str
    original_question: Optional[str] = None
    conversation_history: List[Dict[str, str]] = Field(default_factory=list)


class RefineSqlResponse(BaseModel):
    sql_query: str
    explanation: str
    visual_intent: Optional[VisualIntent] = None
    refinement_applied: str
    visualization_recommendation: Optional[VisualizationRecommendation] = None
    execution_result: Optional[QueryExecutionResult] = None
    saved_to_history: bool = False
