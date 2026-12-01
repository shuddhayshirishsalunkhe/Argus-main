import os
import re
import json
import asyncio
from typing import Dict, Any, List, Optional
try:
    from google import genai
except ImportError:
    genai = None  # type: ignore
from backend import config

_PLACEHOLDER_GEMINI_KEYS = {"", "your_gemini_api_key", "your_api_key", "none", "null", "changeme"}
from text_to_sql.models import (
    DatabaseSchema,
    ColumnMappingAnalysis,
    GenerateSqlResponse,
    ClarificationOption,
    VisualIntent,
    VisualizationRecommendation,
    RefineSqlResponse,
)


# ==============================================================================
# STEP 1: THE GATEKEEPER PROMPT (STRICT PYDANTIC OUTPUT, ZERO SQL ALLOWED)
# ==============================================================================
GATEKEEPER_SYSTEM_PROMPT = """You are a strict data auditor and database vocabulary gatekeeper.
You must NOT write SQL under any circumstances.

STRICT EVALUATION HIERARCHY:
1. SEMANTIC SYNONYMS & BUSINESS VOCABULARY (EVALUATE FIRST):
   "If the user uses general business terms like 'revenue', 'clients', 'volume', or 'cost', and the database contains e-commerce, transactional, or sales data, this is NOT irrelevant. It is a semantic mismatch."
   If the question makes sense in a business context but the exact column names are missing or ambiguous (e.g., 'revenue', 'clients', 'volume', 'spend', 'sales', 'profit', 'cost'):
   You MUST treat it as a semantic mismatch and require column clarification:
   - Set "is_perfect_match" to false.
   - List the ambiguous terms in "ambiguous_terms" (e.g., ["revenue"]).
   - In "candidate_columns", map each ambiguous term to the possible matching schema columns (e.g., {"revenue": ["Sales", "Profit"]} or {"revenue": ["customers.total_spend", "orders.order_amount"]}).
   - DO NOT flag valid business questions as irrelevant.

2. REDEFINE "IRRELEVANT" (ONLY FOR COMPLETELY DISCONNECTED DOMAINS):
   You must ONLY flag a question as "irrelevant" if the core domain of the question is entirely disconnected from the database domain (e.g., asking about weather or cars when the database is about e-commerce sales, asking about cooking recipes, medicine, celebrity gossip, astronomy).
   If and only if the core domain is entirely disconnected:
   - Set "is_irrelevant" to true.
   - Set "is_perfect_match" to false.
   - Provide "message": "This question is not valid or irrelevant to the uploaded database."

3. 100% PERFECT MATCH:
   Set "is_perfect_match" to true ONLY IF every domain term in the question is an exact, character-for-character match with an existing column name in the schema.

Output strict JSON conforming to the ColumnMappingAnalysis model:
{
  "is_perfect_match": false,
  "ambiguous_terms": ["revenue"],
  "candidate_columns": {
    "revenue": ["customers.total_spend", "orders.order_amount"]
  }
}
"""


# ==============================================================================
# STEP 1: THE SCHEMA MAPPER PROMPT (STRICT JSON, ZERO SQL ALLOWED)
# ==============================================================================
SCHEMA_MAPPER_SYSTEM_PROMPT = GATEKEEPER_SYSTEM_PROMPT


# ==============================================================================
# STEP 3: THE SQL GENERATOR PROMPT (RUN ONLY AFTER EXPLICIT RESOLUTION OR PERFECT MATCH)
# ==============================================================================
def build_sql_generator_system_prompt(dialect: str = "SQLite") -> str:
    dialect_notes = (
        "Use standard PostgreSQL syntax (e.g., EXTRACT(YEAR FROM col), CURRENT_DATE - INTERVAL '30 days', double-quoted mixed-case identifiers)."
        if dialect.lower() == "postgresql"
        else "Use standard SQLite syntax (e.g., strftime('%Y', col), date('now', '-30 days'))."
    )
    return f"""You are an expert SQL Architect and Data Visualizer for {dialect} databases.
Your goal is to generate a precise, secure {dialect} query based ONLY on the shared database schema metadata and user question, with the resolved column mappings.

CRITICAL RULES:
1. Target SQL Dialect: {dialect}. {dialect_notes}
2. Use ONLY the tables and columns present in the provided DATABASE SCHEMA. Do NOT reference any excluded or hidden columns.
3. Use the explicit column mappings and resolved clarifications provided. Do NOT change or guess different columns.
4. Produce ONLY read-only SELECT queries. Never generate DROP, DELETE, INSERT, UPDATE, ALTER, TRUNCATE, CREATE, GRANT, or PRAGMA statements.
5. Recommend visualizations:
   - render_chart: true for comparisons across entities (bar), trends over time (line), category distributions (pie)
   - render_chart: false for single numbers/scalars (metric card), simple lists of names, booleans
6. Output strict JSON only:
{{
  "status": "success",
  "sql_query": "SELECT ... FROM ...;",
  "explanation": "Clear plain English explanation of what this query calculates",
  "visualization_recommendation": {{
    "render_chart": true,
    "chart_type": "bar",
    "title": "Title",
    "x_axis_column": "x_col",
    "y_axis_column": "y_col",
    "reason": "Why this chart fits the query"
  }}
}}
"""


SQL_GENERATOR_SYSTEM_PROMPT = build_sql_generator_system_prompt("SQLite")


class TextToSqlEngine:
    """
    Two-Step Agentic Clarification & SQL Generation Engine.
    Enforces rigid separation:
    - Step 1: The Schema Mapper (Zero SQL). Maps vocabulary. If an ambiguous term is found, halts and returns needs_column_clarification.
    - Step 2: Frontend Clarification UI displays: "I see you asked about '[ambiguous_term]'. Which column should I use for this?"
    - Step 3: SQL Generation runs ONLY after user resolution (selected_clarification) or if Step 1 confirmed a 100% perfect match.
    """

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        raw_key = (api_key or config.GEMINI_API_KEY or os.getenv("GEMINI_API_KEY", "") or "").strip()
        self.api_key = "" if raw_key.lower() in _PLACEHOLDER_GEMINI_KEYS else raw_key
        self.model = model or config.GEMINI_MODEL or "gemini-2.5-flash"
        self._client: Optional[Any] = None

        if self.api_key and genai is not None:
            try:
                self._client = genai.Client(api_key=self.api_key)
            except Exception as e:
                print(f"[TextToSqlEngine] Warning: Could not initialize Gemini Client: {e}. Running in autonomous mode.")
                self._client = None

    @property
    def is_live(self) -> bool:
        return bool(self._client and self.api_key)

    async def evaluate_and_generate(
        self,
        schema: DatabaseSchema,
        question: str,
        selected_clarification: Optional[str] = None,
        conversation_history: Optional[List[Dict[str, str]]] = None
    ) -> GenerateSqlResponse:
        """
        Main Entry Point: Strictly enforces the Gatekeeper sequence with semantic intent evaluated FIRST.
        """
        # Step 2: If user already clicked a clarification button or provided an explicit column, proceed directly to SQL Generator:
        if selected_clarification:
            return await self._generate_sql_step3(
                schema=schema,
                question=question,
                resolved_column=selected_clarification,
                conversation_history=conversation_history
            )

        # Step 1: Run The Gatekeeper (EVALUATES SEMANTIC INTENT FIRST)
        # If the user uses general business terms like 'revenue', 'clients', 'volume', or 'cost',
        # this is NOT irrelevant. It is a semantic mismatch.
        analysis = await self.run_gatekeeper(schema, question)
        if not analysis.is_perfect_match:
            return self.build_clarification_from_analysis(analysis, schema, question)

        # Irrelevancy Guardrail: Evaluated ONLY after semantic business vocabulary checks pass
        # and only if the core domain is entirely disconnected (e.g. cars, weather, cooking).
        if self.is_irrelevant_question(schema, question):
            return GenerateSqlResponse(
                status="irrelevant",
                is_ambiguous=False,
                message="This question is not valid or irrelevant to the uploaded database.",
                explanation="This question is not valid or irrelevant to the uploaded database. Please ask questions relating to the tables and columns present in your database schema."
            )

        # Step 2: Gatekeeper confirmed 100% perfect match; proceed to SQL Generation
        return await self._generate_sql_step3(
            schema=schema,
            question=question,
            resolved_column=None,
            conversation_history=conversation_history
        )

    def is_irrelevant_question(self, schema: DatabaseSchema, question: str) -> bool:
        """
        Determines if the question's core domain is entirely disconnected from the database domain
        (e.g., asking about weather, cars, cooking, sports when the database is about e-commerce/sales).
        Business terms like 'revenue', 'clients', 'volume', 'cost', 'sales', 'profit', etc.,
        are NEVER considered irrelevant.
        """
        q_lower = question.lower().strip()
        all_cols_flat = [c.name.lower() for t in schema.tables for c in t.columns]
        all_tables_flat = [t.name.lower() for t in schema.tables]

        # General business, financial, e-commerce, and analytical vocabulary are NEVER irrelevant:
        business_terms = [
            "revenue", "sales", "spend", "cost", "price", "profit", "margin", "income", "turnover", "earnings",
            "client", "clients", "customer", "customers", "buyer", "buyers", "user", "users",
            "order", "orders", "volume", "transaction", "transactions", "product", "products",
            "item", "items", "inventory", "stock", "rating", "ratings", "discount", "payment",
            "total", "sum", "average", "avg", "count", "amount", "record", "records",
            "year", "month", "quarter", "date", "annual", "period", "recent", "latest"
        ]
        if any(re.search(r"\b" + re.escape(w) + r"\b", q_lower) for w in business_terms):
            return False

        # Explicit off-domain keywords
        irrelevant_keywords = [
            "car", "cars", "ferrari", "porsche", "lamborghini", "bmw", "mercedes", "automobile", "engine",
            "weather", "temperature", "forecast", "rain", "snow", "climate",
            "recipe", "cake", "bake", "chocolate", "cook", "cooking", "dinner recipe",
            "soccer", "football", "basketball", "nba", "nfl", "tennis", "fifa", "olympics",
            "president", "election", "senate", "politics", "political",
            "quantum", "physics", "relativity", "particle", "astronomy", "planet", "galaxy",
            "hospital", "doctor", "fever", "cough", "symptom", "medicine",
            "movie", "actor", "cinema", "director", "song lyrics", "album"
        ]
        has_irrelevant_term = any(
            re.search(r"\b" + re.escape(w) + r"\b", q_lower) for w in irrelevant_keywords
            if not any(w in tbl for tbl in all_tables_flat) and not any(w in c for c in all_cols_flat)
        )
        return has_irrelevant_term

    async def run_gatekeeper(
        self,
        schema: DatabaseSchema,
        question: str
    ) -> ColumnMappingAnalysis:
        """
        Step 1: The Gatekeeper (Strict Pydantic Output).
        Audits vocabulary before any SQL generation is attempted.
        DOES NOT WRITE SQL.
        """
        if self.is_live and self._client:
            try:
                prompt = f"""DATABASE SCHEMA:
{schema.ddl_summary}

USER QUESTION:
"{question}"

INSTRUCTIONS:
You are a strict data auditor. You must NOT write SQL.
If a user asks for 'revenue', 'clients', 'cost', 'spend', 'volume', or any term that is not an exact character-for-character match with a column name in the database schema, you MUST set 'is_perfect_match' to False and list the candidates.
Output ONLY valid JSON conforming to the ColumnMappingAnalysis model."""

                loop = asyncio.get_event_loop()
                response = await loop.run_in_executor(
                    None,
                    lambda: self._client.models.generate_content(
                        model=self.model,
                        contents=f"{GATEKEEPER_SYSTEM_PROMPT}\n\n---\n{prompt}",
                        config={
                            "response_mime_type": "application/json",
                            "response_schema": ColumnMappingAnalysis
                        }
                    )
                )
                parsed = self._extract_json(response.text)
                if parsed:
                    return ColumnMappingAnalysis.model_validate(parsed)
            except Exception as e:
                print(f"[TextToSqlEngine] Gatekeeper live call failed: {e}. Using deterministic gatekeeper.")

        return self._heuristic_gatekeeper(schema, question)

    def _heuristic_gatekeeper(
        self,
        schema: DatabaseSchema,
        question: str
    ) -> ColumnMappingAnalysis:
        """Deterministic Gatekeeper implementation enforcing strict column vocabulary checks."""
        q_lower = question.lower().strip()
        all_cols_flat = [c.name.lower() for t in schema.tables for c in t.columns]
        all_tables_flat = [t.name.lower() for t in schema.tables]

        # 1. 'revenue' check
        is_revenue = any(w in q_lower for w in ["revenue", "turnover", "income", "earnings"])
        has_exact_revenue = "revenue" in all_cols_flat
        has_total_spend = "total_spend" in all_cols_flat
        has_order_amount = "order_amount" in all_cols_flat
        specifies_order = any(w in q_lower for w in ["completed", "orders", "order amount", "transactions"])
        specifies_spend = any(w in q_lower for w in ["total spend", "customer spend", "lifetime spend"])

        if is_revenue and not has_exact_revenue and not specifies_order and not specifies_spend:
            candidates = []
            if has_total_spend:
                candidates.append("customers.total_spend" if "customers" in all_tables_flat else "total_spend")
            if has_order_amount:
                candidates.append("orders.order_amount" if "orders" in all_tables_flat else "order_amount")
            if "sales" in all_cols_flat:
                candidates.append("Sales")
            if "profit" in all_cols_flat:
                candidates.append("Profit")
            if not candidates:
                candidates = [c.name for t in schema.tables for c in t.columns if any(w in c.name.lower() for w in ["spend", "amount", "price", "sales", "val"])]
            if not candidates:
                candidates = ["Sales", "Profit"]
            return ColumnMappingAnalysis(
                is_perfect_match=False,
                ambiguous_terms=["revenue"],
                candidate_columns={"revenue": candidates}
            )

        # 2. 'clients' or 'buyers' check
        is_clients = any(w in q_lower for w in ["clients", "buyers"]) and not any(w in q_lower for w in ["best", "top"])
        if is_clients and not any(w in all_cols_flat for w in ["clients", "buyers"]):
            candidates = []
            if "full_name" in all_cols_flat:
                candidates.append("customers.full_name" if "customers" in all_tables_flat else "full_name")
            if "customer_id" in all_cols_flat:
                candidates.append("customers.customer_id" if "customers" in all_tables_flat else "customer_id")
            if not candidates:
                candidates = ["Client_Name", "Client_ID"]
            term = "clients" if "client" in q_lower else "buyers"
            return ColumnMappingAnalysis(
                is_perfect_match=False,
                ambiguous_terms=[term],
                candidate_columns={term: candidates}
            )

        # 3. 'cost' check
        if "cost" in q_lower and "cost" not in all_cols_flat:
            candidates = []
            if "price" in all_cols_flat:
                candidates.append("products.price" if "products" in all_tables_flat else "price")
            if "order_amount" in all_cols_flat:
                candidates.append("orders.order_amount" if "orders" in all_tables_flat else "order_amount")
            if not candidates:
                candidates = ["Cost", "Expense"]
            return ColumnMappingAnalysis(
                is_perfect_match=False,
                ambiguous_terms=["cost"],
                candidate_columns={"cost": candidates}
            )

        # 4. 'volume' check
        if "volume" in q_lower and "volume" not in all_cols_flat:
            candidates = []
            if "order_amount" in all_cols_flat:
                candidates.append("orders.order_amount" if "orders" in all_tables_flat else "order_amount")
            if "order_count" in all_cols_flat:
                candidates.append("customers.order_count" if "customers" in all_tables_flat else "order_count")
            if not candidates:
                candidates = ["Sales_Volume", "Order_Count"]
            return ColumnMappingAnalysis(
                is_perfect_match=False,
                ambiguous_terms=["volume"],
                candidate_columns={"volume": candidates}
            )

        # 5. Metric Ambiguity ('best customer' / 'top customer')
        if ("customer" in q_lower or "user" in q_lower or "client" in q_lower) and any(w in q_lower for w in ["best", "top", "valuable"]):
            candidates = []
            if "total_spend" in all_cols_flat:
                candidates.append("customers.total_spend" if "customers" in all_tables_flat else "total_spend")
            if "order_count" in all_cols_flat:
                candidates.append("customers.order_count" if "customers" in all_tables_flat else "order_count")
            if not candidates:
                candidates = ["total_spend", "order_count"]
            return ColumnMappingAnalysis(
                is_perfect_match=False,
                ambiguous_terms=["best customer"],
                candidate_columns={"best customer": candidates}
            )

        # 6. 'top products'
        if ("product" in q_lower or "item" in q_lower) and any(w in q_lower for w in ["best", "top", "popular"]) and not ("rating" in q_lower or "price" in q_lower or "stock" in q_lower):
            candidates = []
            for col in ["rating", "price", "stock_quantity"]:
                if col in all_cols_flat:
                    candidates.append(f"products.{col}" if "products" in all_tables_flat else col)
            if not candidates:
                candidates = ["rating", "price"]
            return ColumnMappingAnalysis(
                is_perfect_match=False,
                ambiguous_terms=["top products"],
                candidate_columns={"top products": candidates}
            )

        # Default: Exact character-for-character match
        return ColumnMappingAnalysis(
            is_perfect_match=True,
            ambiguous_terms=[],
            candidate_columns={}
        )

    def build_clarification_from_analysis(
        self,
        analysis: ColumnMappingAnalysis,
        schema: DatabaseSchema,
        question: str
    ) -> GenerateSqlResponse:
        """Converts a ColumnMappingAnalysis gatekeeper result into a structured clarification response."""
        first_term = analysis.ambiguous_terms[0] if analysis.ambiguous_terms else "term"
        candidates = analysis.candidate_columns.get(first_term, [])
        if not candidates and analysis.candidate_columns:
            candidates = next(iter(analysis.candidate_columns.values()))

        # "Did you mean [Sales] or [Profit]?"
        clean_cols = [c.split(".")[-1] for c in candidates]
        col_names_str = " or ".join([f"[{col}]" for col in clean_cols]) if clean_cols else "[Option]"
        clarification_q = f"Did you mean {col_names_str}?"

        options = [
            ClarificationOption(
                id=f"col_{i+1}",
                label=col,
                description=f"Use column '{col}' for '{first_term}'"
            )
            for i, col in enumerate(candidates)
        ]

        return GenerateSqlResponse(
            status="needs_column_clarification",
            is_ambiguous=True,
            is_perfect_match=False,
            ambiguous_terms=analysis.ambiguous_terms,
            ambiguous_term=first_term,
            candidate_columns=analysis.candidate_columns,
            possible_columns=candidates,
            column_mapping_analysis=analysis,
            clarification_question=clarification_q,
            clarification_options=options,
            message=f"Ambiguous column terms detected: {', '.join(analysis.ambiguous_terms)}. Please select a column.",
            ambiguity_reason=f"The term '{first_term}' does not match an exact column name and could refer to multiple columns.",
            visualization_recommendation=VisualizationRecommendation(
                render_chart=False,
                reason="Clarification required before visualization can be determined."
            )
        )

    async def _run_schema_mapper_step1(
        self,
        schema: DatabaseSchema,
        question: str,
        conversation_history: Optional[List[Dict[str, str]]] = None
    ) -> GenerateSqlResponse:
        """
        Step 1: The Schema Mapper.
        Takes user question and database schema, outputs ONLY a JSON object evaluating vocabulary.
        DOES NOT WRITE SQL.
        """
        if self.is_live and self._client:
            try:
                prompt = f"""DATABASE SCHEMA:
{schema.ddl_summary}

USER QUESTION:
"{question}"

INSTRUCTIONS:
Map the nouns in the user's question to the exact database columns.
If a term is ambiguous (e.g., 'revenue', 'clients', 'volume') and could refer to multiple columns, or if it doesn't perfectly match a column name, you MUST flag it with status: "needs_column_clarification".
Do NOT write SQL under any circumstances.
Return strict JSON only."""

                loop = asyncio.get_event_loop()
                response = await loop.run_in_executor(
                    None,
                    lambda: self._client.models.generate_content(
                        model=self.model,
                        contents=f"{SCHEMA_MAPPER_SYSTEM_PROMPT}\n\n---\n{prompt}"
                    )
                )
                parsed = self._extract_json(response.text)
                if parsed:
                    return self._build_mapper_response(parsed, schema, question)
            except Exception as e:
                print(f"[TextToSqlEngine] Schema mapper live error: {e}. Falling back to heuristic mapper.")

        # Heuristic Step 1 Schema Mapper
        return self._heuristic_map_schema(schema, question)

    def _build_mapper_response(
        self,
        data: Dict[str, Any],
        schema: DatabaseSchema,
        question: str
    ) -> GenerateSqlResponse:
        status = data.get("status", "mapped")

        # Irrelevancy
        if status == "irrelevant":
            return GenerateSqlResponse(
                status="irrelevant",
                is_ambiguous=False,
                message=data.get("message", "This question is not valid or irrelevant to the uploaded database."),
                explanation=data.get("explanation", "The question does not relate to the database schema.")
            )

        # Semantic column ambiguity
        if status == "needs_column_clarification":
            ambiguous_term = data.get("ambiguous_term", "term")
            possible_cols = data.get("possible_columns", [])
            q_text = f"I see you asked about '{ambiguous_term}'. Which column should I use for this?"
            options = [
                ClarificationOption(
                    id=f"col_{i+1}",
                    label=col,
                    description=f"Use column '{col}' for '{ambiguous_term}'"
                )
                for i, col in enumerate(possible_cols)
            ]
            return GenerateSqlResponse(
                status="needs_column_clarification",
                is_ambiguous=True,
                reason="semantic_mapping",
                ambiguous_term=ambiguous_term,
                possible_columns=possible_cols,
                candidate_columns=possible_cols,
                clarification_question=q_text,
                clarification_options=options,
                ambiguity_reason=f"The term '{ambiguous_term}' does not match an exact column name and could refer to multiple columns.",
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=False,
                    reason="Clarification required before visualization can be determined."
                )
            )

        # Metric ambiguity
        if status == "needs_clarification":
            options = []
            for i, opt in enumerate(data.get("clarification_options", [])):
                if isinstance(opt, dict):
                    options.append(ClarificationOption(
                        id=opt.get("id", f"opt_{i+1}"),
                        label=opt.get("label", "Option"),
                        description=opt.get("description", ""),
                        sql_snippet=opt.get("sql_snippet")
                    ))
            return GenerateSqlResponse(
                status="needs_clarification",
                is_ambiguous=True,
                reason=data.get("reason", "metric_ambiguity"),
                clarification_question=data.get("clarification_question", "Could you clarify this metric?"),
                clarification_options=options,
                ambiguity_reason=data.get("ambiguity_reason", "Multiple computational definitions exist."),
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=False,
                    reason="Clarification required before visualization can be determined."
                )
            )

        # 100% mapped match
        return GenerateSqlResponse(status="mapped", is_ambiguous=False)

    def _heuristic_map_schema(
        self,
        schema: DatabaseSchema,
        question: str
    ) -> GenerateSqlResponse:
        """Deterministic Step 1 Schema Mapper."""
        q_lower = question.lower().strip()
        all_cols_flat = [c.name.lower() for t in schema.tables for c in t.columns]
        all_tables_flat = [t.name.lower() for t in schema.tables]

        # 1. Irrelevant Question Guardrail
        irrelevant_keywords = [
            "car", "cars", "ferrari", "porsche", "lamborghini", "bmw", "mercedes", "automobile", "engine",
            "weather", "temperature", "forecast", "rain", "snow", "climate",
            "recipe", "cake", "bake", "chocolate", "cook", "cooking", "dinner recipe",
            "soccer", "football", "basketball", "nba", "nfl", "tennis", "fifa", "olympics",
            "president", "election", "senate", "politics", "political",
            "quantum", "physics", "relativity", "particle", "astronomy", "planet", "galaxy",
            "hospital", "doctor", "fever", "cough", "symptom", "medicine",
            "movie", "actor", "cinema", "director", "song lyrics", "album"
        ]
        has_irrelevant_term = any(
            re.search(r"\b" + re.escape(w) + r"\b", q_lower) for w in irrelevant_keywords
            if not any(w in tbl for tbl in all_tables_flat) and not any(w in c for c in all_cols_flat)
        )

        schema_tokens = set(all_tables_flat)
        for tbl in all_tables_flat:
            schema_tokens.add(tbl.rstrip("s"))
        for col in all_cols_flat:
            schema_tokens.update(col.split("_"))

        if any(t in all_tables_flat for t in ("customers", "orders", "products")):
            schema_tokens.update([
                "customer", "order", "product", "client", "buyer", "user", "spend", "sales", "revenue",
                "price", "cost", "item", "rating", "stock", "payment", "card", "date", "status", "country",
                "email", "amount", "transaction", "bought", "purchased", "sold"
            ])

        stop_words = {
            "what", "is", "the", "of", "our", "me", "show", "list", "get", "find", "tell", "how",
            "many", "much", "are", "there", "all", "in", "a", "an", "on", "for", "with", "by", "to",
            "from", "give", "display", "calculate", "can", "you", "please", "we", "have", "do", "does",
            "who", "which", "record", "records", "row", "rows", "item", "items", "entry", "entries",
            "data", "everything", "table", "tables", "column", "columns", "database", "dataset", "select"
        }
        words = re.findall(r"\b[a-z]{3,}\b", q_lower)
        content_words = [w for w in words if w not in stop_words]

        if has_irrelevant_term or (content_words and not any(cw in schema_tokens or any(cw in st for st in schema_tokens) for cw in content_words)):
            return GenerateSqlResponse(
                status="irrelevant",
                is_ambiguous=False,
                message="This question is not valid or irrelevant to the uploaded database.",
                explanation="This question is not valid or irrelevant to the uploaded database. Please ask questions relating to the tables and columns present in your database schema."
            )

        # 2. Ambiguous Column Vocabulary check (e.g., 'revenue', 'clients', 'volume')
        is_revenue = any(w in q_lower for w in ["revenue", "turnover", "income", "earnings"])
        has_exact_revenue = "revenue" in all_cols_flat
        has_total_spend = "total_spend" in all_cols_flat
        has_order_amount = "order_amount" in all_cols_flat
        specifies_order = any(w in q_lower for w in ["completed", "orders", "order amount", "transactions"])
        specifies_spend = any(w in q_lower for w in ["total spend", "customer spend", "lifetime spend"])

        # Revenue ambiguity:
        if is_revenue and not has_exact_revenue and has_total_spend and has_order_amount and not specifies_order and not specifies_spend:
            possible_cols = ["customers.total_spend", "orders.order_amount"]
            return GenerateSqlResponse(
                status="needs_column_clarification",
                is_ambiguous=True,
                reason="semantic_mapping",
                ambiguous_term="revenue",
                possible_columns=possible_cols,
                candidate_columns=possible_cols,
                clarification_question="I see you asked about 'revenue'. Which column should I use for this?",
                clarification_options=[
                    ClarificationOption(id="col_1", label="customers.total_spend", description="Calculate using customer lifetime total_spend (customers table)"),
                    ClarificationOption(id="col_2", label="orders.order_amount", description="Calculate using transaction order_amount from completed orders (orders table)")
                ],
                ambiguity_reason="The term 'revenue' does not match an exact column name and could refer to either customers.total_spend or orders.order_amount.",
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=False,
                    reason="Clarification required before visualization can be determined."
                )
            )

        # Clients / buyers ambiguity:
        is_clients = any(w in q_lower for w in ["clients", "buyers"]) and not any(w in q_lower for w in ["best", "top"])
        if is_clients and "full_name" in all_cols_flat and "customer_id" in all_cols_flat:
            term = "clients" if "client" in q_lower else "buyers"
            possible_cols = ["customers.full_name", "customers.customer_id"]
            return GenerateSqlResponse(
                status="needs_column_clarification",
                is_ambiguous=True,
                reason="semantic_mapping",
                ambiguous_term=term,
                possible_columns=possible_cols,
                candidate_columns=possible_cols,
                clarification_question=f"I see you asked about '{term}'. Which column should I use for this?",
                clarification_options=[
                    ClarificationOption(id="col_1", label="customers.full_name", description="Identify by customer full name"),
                    ClarificationOption(id="col_2", label="customers.customer_id", description="Identify by numeric customer ID")
                ],
                ambiguity_reason=f"The term '{term}' could refer to either full_name or customer_id.",
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=False,
                    reason="Clarification required before visualization can be determined."
                )
            )

        # Volume ambiguity:
        if "volume" in q_lower and "order_amount" in all_cols_flat and "order_count" in all_cols_flat:
            possible_cols = ["orders.order_amount", "customers.order_count"]
            return GenerateSqlResponse(
                status="needs_column_clarification",
                is_ambiguous=True,
                reason="semantic_mapping",
                ambiguous_term="volume",
                possible_columns=possible_cols,
                candidate_columns=possible_cols,
                clarification_question="I see you asked about 'volume'. Which column should I use for this?",
                clarification_options=[
                    ClarificationOption(id="col_1", label="orders.order_amount", description="Total monetary transaction volume"),
                    ClarificationOption(id="col_2", label="customers.order_count", description="Count of orders placed")
                ],
                ambiguity_reason="Volume could refer to monetary volume (order_amount) or order transaction count (order_count).",
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=False,
                    reason="Clarification required before visualization can be determined."
                )
            )

        # 3. Metric Definition Ambiguity
        if ("customer" in q_lower or "user" in q_lower or "client" in q_lower) and any(w in q_lower for w in ["best", "top", "valuable", "highest"]):
            return GenerateSqlResponse(
                status="needs_clarification",
                reason="metric_ambiguity",
                is_ambiguous=True,
                clarification_question="How would you like to define 'best customer'?",
                clarification_options=[
                    ClarificationOption(id="opt_highest_spend", label="Highest Total Spend", description="Rank customers by cumulative spend (total_spend DESC)", sql_snippet="ORDER BY total_spend DESC"),
                    ClarificationOption(id="opt_most_orders", label="Most Orders Placed", description="Rank customers by order count (order_count DESC)", sql_snippet="ORDER BY order_count DESC"),
                    ClarificationOption(id="opt_avg_order_value", label="Highest Average Order Value", description="Rank by spend efficiency", sql_snippet="ORDER BY (total_spend / NULLIF(order_count, 0)) DESC")
                ],
                ambiguity_reason="The database contains both cumulative spend and purchase frequency metrics.",
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=False,
                    reason="Clarification required before visualization can be determined."
                )
            )

        if ("product" in q_lower or "item" in q_lower) and any(w in q_lower for w in ["best", "top", "popular", "valuable"]) and not ("rating" in q_lower or "price" in q_lower or "stock" in q_lower):
            return GenerateSqlResponse(
                status="needs_clarification",
                reason="metric_ambiguity",
                is_ambiguous=True,
                clarification_question="How should 'top products' be ranked?",
                clarification_options=[
                    ClarificationOption(id="opt_highest_rating", label="Highest Customer Rating", description="Rank by customer review scores (rating DESC)", sql_snippet="ORDER BY rating DESC"),
                    ClarificationOption(id="opt_highest_price", label="Highest Unit Price", description="Rank from highest to lowest price (price DESC)", sql_snippet="ORDER BY price DESC"),
                    ClarificationOption(id="opt_highest_stock", label="Highest In-Stock Volume", description="Rank by inventory on hand (stock_quantity DESC)", sql_snippet="ORDER BY stock_quantity DESC")
                ],
                ambiguity_reason="Catalog tracks ratings, prices, and inventory levels.",
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=False,
                    reason="Clarification required before visualization can be determined."
                )
            )

        if ("recent" in q_lower or "latest" in q_lower) and not any(spec in q_lower for spec in ["last 7", "last 30", "today", "yesterday"]):
            return GenerateSqlResponse(
                status="needs_clarification",
                reason="metric_ambiguity",
                is_ambiguous=True,
                clarification_question="What timeframe should 'recent' encompass?",
                clarification_options=[
                    ClarificationOption(id="opt_latest_10", label="Latest 10 Transactions", description="Show the 10 most recent entries", sql_snippet="ORDER BY order_date DESC LIMIT 10"),
                    ClarificationOption(id="opt_past_30_days", label="Past 30 Days", description="Filter records within the last 30 days", sql_snippet="WHERE order_date >= date('now', '-30 days')"),
                    ClarificationOption(id="opt_current_year", label="Current Year", description="Filter records within the current calendar year", sql_snippet="WHERE strftime('%Y', order_date) = strftime('%Y', 'now')")
                ],
                ambiguity_reason="The question does not define the time horizon for 'recent'.",
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=False,
                    reason="Clarification required before visualization can be determined."
                )
            )

        # 4. 100% matched: ready for Step 3 SQL Generation
        return GenerateSqlResponse(status="mapped", is_ambiguous=False)

    def _resolve_dialect(self, schema: DatabaseSchema) -> str:
        """Determines active SQL dialect ('PostgreSQL' vs 'SQLite') from schema source."""
        if (schema.dialect or "").lower() == "postgresql" or (schema.database_type or "").lower() == "postgresql":
            return "PostgreSQL"
        return "SQLite"

    async def _generate_sql_step3(
        self,
        schema: DatabaseSchema,
        question: str,
        resolved_column: Optional[str] = None,
        conversation_history: Optional[List[Dict[str, str]]] = None
    ) -> GenerateSqlResponse:
        """
        Step 3: Actual Text-to-SQL Generation.
        Executed ONLY after Step 1 has mapped the schema 100% OR after the user resolved column ambiguity.
        """
        dialect = self._resolve_dialect(schema)
        system_prompt = build_sql_generator_system_prompt(dialect)

        if self.is_live and self._client:
            try:
                context_notes = [f"TARGET SQL DIALECT: {dialect}"]
                if resolved_column:
                    context_notes.append(f"EXPLICIT COLUMN RESOLUTION: The user explicitly specified to use column: '{resolved_column}'.")
                if conversation_history:
                    history_str = "\n".join(f"- {h.get('role', 'user')}: {h.get('content', '')}" for h in conversation_history[-3:])
                    context_notes.append(f"CONVERSATION HISTORY:\n{history_str}")

                notes_block = "\n\n".join(context_notes)
                prompt = f"""DATABASE SCHEMA ({dialect}):
{schema.ddl_summary}

USER QUESTION:
"{question}"

{notes_block}

INSTRUCTIONS:
Generate a valid read-only {dialect} SELECT query for this question using ONLY the tables/columns in the DATABASE SCHEMA above.
Determine if the query results are suitable for a dynamic chart.
Return ONLY valid JSON matching the system output schema."""

                loop = asyncio.get_event_loop()
                response = await loop.run_in_executor(
                    None,
                    lambda: self._client.models.generate_content(
                        model=self.model,
                        contents=f"{system_prompt}\n\n---\n{prompt}"
                    )
                )
                parsed = self._extract_json(response.text)
                if parsed and "sql_query" in parsed:
                    vis_rec = self._parse_visualization_recommendation(parsed.get("visualization_recommendation"))
                    return GenerateSqlResponse(
                        status="success",
                        is_ambiguous=False,
                        sql_query=parsed["sql_query"].strip(),
                        explanation=parsed.get("explanation", f"{dialect} query generated successfully."),
                        visualization_recommendation=vis_rec
                    )
            except Exception as e:
                print(f"[TextToSqlEngine] Step 3 Live Gemini call error: {e}. Falling back to heuristic generator.")

        # Heuristic Step 3 SQL Generator
        return self._heuristic_generate_sql(schema, question, resolved_column)

    def _heuristic_generate_sql(
        self,
        schema: DatabaseSchema,
        question: str,
        resolved_column: Optional[str] = None
    ) -> GenerateSqlResponse:
        """Deterministic Step 3 SQL Generation with explicit column resolution & dialect support."""
        q_lower = question.lower()
        dialect = self._resolve_dialect(schema)
        all_col_map = {t.name.lower(): [c.name.lower() for c in t.columns] for t in schema.tables}
        orig_col_map = {t.name.lower(): {c.name.lower(): c.name for c in t.columns} for t in schema.tables}

        target_table = schema.tables[0].name if schema.tables else "records"
        for t in schema.tables:
            if t.name.lower() in q_lower or t.name.lower().rstrip("s") in q_lower:
                target_table = t.name
                break
        target_cols = all_col_map.get(target_table.lower(), [])

        def pick_existing(table_key: str, desired: List[str]) -> str:
            avail = orig_col_map.get(table_key, {})
            selected = [avail[c.lower()] for c in desired if c.lower() in avail]
            if not selected:
                selected = list(avail.values())[:4] or ["*"]
            return ", ".join(selected)

        # ==================== CASE A: USER PROVIDED EXPLICIT RESOLUTION ====================
        if resolved_column:
            res_lower = resolved_column.lower()
            if "spend" in res_lower:
                if any(k in q_lower for k in ["customer", "user", "client", "who", "best", "top", "rank", "person"]):
                    cols_str = pick_existing("customers", ["full_name", "total_spend", "order_count", "country"])
                    return GenerateSqlResponse(
                        status="success",
                        is_ambiguous=False,
                        sql_query=f"SELECT {cols_str}\nFROM customers\nORDER BY total_spend DESC\nLIMIT 10;",
                        explanation="Retrieved top customers ordered by total_spend descending as resolved.",
                        visualization_recommendation=VisualizationRecommendation(
                            render_chart=True,
                            chart_type="bar",
                            title="Top Customers by Lifetime Spend",
                            x_axis_column="full_name",
                            y_axis_column="total_spend",
                            reason="Bar chart visualizes comparison across top customers by total_spend."
                        )
                    )
                else:
                    return GenerateSqlResponse(
                        status="success",
                        is_ambiguous=False,
                        sql_query="SELECT SUM(total_spend) AS total_revenue\nFROM customers;",
                        explanation="Calculates cumulative revenue across all customers using the resolved column customers.total_spend.",
                        visualization_recommendation=VisualizationRecommendation(
                            render_chart=False,
                            reason="Single scalar metric displayed as a metric card."
                        )
                    )
            elif "order_amount" in res_lower:
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query="SELECT SUM(order_amount) AS total_revenue\nFROM orders\nWHERE order_status = 'COMPLETED';",
                    explanation="Calculates total revenue across completed transactions using the resolved column orders.order_amount.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=False,
                        reason="Single scalar metric displayed as a metric card."
                    )
                )
            elif "full_name" in res_lower:
                cols_str = pick_existing("customers", ["customer_id", "full_name", "email", "country"])
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query=f"SELECT {cols_str}\nFROM customers\nORDER BY customer_id ASC\nLIMIT 20;",
                    explanation="Retrieves client records displaying full names as resolved.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=False,
                        reason="Data displayed as table (Visualization not applicable)."
                    )
                )
            elif "customer_id" in res_lower:
                cols_str = pick_existing("customers", ["customer_id", "email", "status", "country"])
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query=f"SELECT {cols_str}\nFROM customers\nORDER BY customer_id ASC\nLIMIT 20;",
                    explanation="Retrieves client records by customer ID as resolved.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=False,
                        reason="Data displayed as table (Visualization not applicable)."
                    )
                )
            elif "order_count" in res_lower or "order" in res_lower:
                cols_str = pick_existing("customers", ["full_name", "order_count", "total_spend", "country"])
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query=f"SELECT {cols_str}\nFROM customers\nORDER BY order_count DESC\nLIMIT 10;",
                    explanation="Retrieves top 10 customers ranked by lifetime order count as resolved.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=True,
                        chart_type="bar",
                        title="Top Customers by Order Count",
                        x_axis_column="full_name",
                        y_axis_column="order_count",
                        reason="Bar chart visualizes comparison across customers by purchase frequency."
                    )
                )
            elif "avg" in res_lower:
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query="SELECT full_name, ROUND(total_spend / NULLIF(order_count, 0), 2) AS avg_order_value\nFROM customers\nORDER BY avg_order_value DESC\nLIMIT 10;",
                    explanation="Retrieves top customers ranked by average order value as resolved.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=True,
                        chart_type="bar",
                        title="Top Customers by Average Order Value",
                        x_axis_column="full_name",
                        y_axis_column="avg_order_value",
                        reason="Bar chart visualizes spend efficiency across customers."
                    )
                )
            elif "rating" in res_lower:
                cols_str = pick_existing("products", ["product_name", "rating", "category", "price"])
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query=f"SELECT {cols_str}\nFROM products\nORDER BY rating DESC\nLIMIT 10;",
                    explanation="Retrieves top products ranked by customer satisfaction rating as resolved.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=True,
                        chart_type="bar",
                        title="Top Products by Rating",
                        x_axis_column="product_name",
                        y_axis_column="rating",
                        reason="Bar chart visualizes product ratings."
                    )
                )
            elif "price" in res_lower:
                cols_str = pick_existing("products", ["product_name", "price", "rating", "stock_quantity"])
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query=f"SELECT {cols_str}\nFROM products\nORDER BY price DESC\nLIMIT 10;",
                    explanation="Retrieves top products ordered by unit price as resolved.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=True,
                        chart_type="bar",
                        title="Top Products by Unit Price",
                        x_axis_column="product_name",
                        y_axis_column="price",
                        reason="Bar chart compares product prices."
                    )
                )
            elif "stock" in res_lower:
                cols_str = pick_existing("products", ["product_name", "stock_quantity", "category", "price"])
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query=f"SELECT {cols_str}\nFROM products\nORDER BY stock_quantity DESC\nLIMIT 10;",
                    explanation="Retrieves products ordered by stock quantity on hand as resolved.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=True,
                        chart_type="bar",
                        title="Products by Stock Quantity",
                        x_axis_column="product_name",
                        y_axis_column="stock_quantity",
                        reason="Bar chart displays inventory levels."
                    )
                )
            elif "30 days" in res_lower:
                date_filter = (
                    "order_date >= CURRENT_DATE - INTERVAL '30 days'"
                    if dialect == "PostgreSQL"
                    else "order_date >= date('now', '-30 days')"
                )
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query=f"SELECT order_id, order_date, order_amount, order_status\nFROM orders\nWHERE {date_filter}\nORDER BY order_date ASC;",
                    explanation=f"Retrieves orders from the past 30 days ({dialect}) as resolved.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=True,
                        chart_type="line",
                        title="Order Volume (Past 30 Days)",
                        x_axis_column="order_date",
                        y_axis_column="order_amount",
                        reason="Line chart shows chronological order trends."
                    )
                )
            elif "year" in res_lower:
                year_filter = (
                    "EXTRACT(YEAR FROM order_date) = EXTRACT(YEAR FROM CURRENT_DATE)"
                    if dialect == "PostgreSQL"
                    else "strftime('%Y', order_date) = strftime('%Y', 'now')"
                )
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query=f"SELECT order_id, order_date, order_amount, order_status\nFROM orders\nWHERE {year_filter}\nORDER BY order_date ASC;",
                    explanation=f"Retrieves orders from the current calendar year ({dialect}) as resolved.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=True,
                        chart_type="line",
                        title="Order Volume (Current Year)",
                        x_axis_column="order_date",
                        y_axis_column="order_amount",
                        reason="Line chart shows annual activity."
                    )
                )
            elif "latest" in res_lower:
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query="SELECT order_id, order_date, order_amount, order_status\nFROM orders\nORDER BY order_date DESC\nLIMIT 10;",
                    explanation="Retrieves the 10 most recent orders as resolved.",
                    visualization_recommendation=VisualizationRecommendation(
                        render_chart=True,
                        chart_type="line",
                        title="Latest 10 Orders",
                        x_axis_column="order_date",
                        y_axis_column="order_amount",
                        reason="Line chart shows recent transaction volumes."
                    )
                )
            else:
                # Generic resolution for arbitrary database tables (PostgreSQL, CSV, GitHub .sql)
                res_tbl = target_table
                res_col = resolved_column.strip()
                if "." in res_col:
                    parts = res_col.split(".", 1)
                    res_tbl, res_col = parts[0], parts[1]
                else:
                    for t in schema.tables:
                        if any(c.name.lower() == res_col.lower() for c in t.columns):
                            res_tbl = t.name
                            break

                is_agg = any(k in q_lower for k in ["total", "sum", "revenue", "sales", "profit", "cost", "average", "avg"])
                if is_agg:
                    agg_fn = "AVG" if ("average" in q_lower or "avg" in q_lower) else "SUM"
                    sql = f"SELECT {agg_fn}({res_col}) AS {agg_fn.lower()}_{res_col}\nFROM {res_tbl};"
                    vis_rec = VisualizationRecommendation(
                        render_chart=False,
                        reason="Single scalar metric displayed as a metric card."
                    )
                else:
                    sql = f"SELECT {res_col}\nFROM {res_tbl}\nORDER BY {res_col} DESC\nLIMIT 20;"
                    vis_rec = VisualizationRecommendation(
                        render_chart=False,
                        reason="Data displayed as table."
                    )
                return GenerateSqlResponse(
                    status="success",
                    is_ambiguous=False,
                    sql_query=sql,
                    explanation=f"Executed {dialect} query using explicitly resolved column '{res_tbl}.{res_col}'.",
                    visualization_recommendation=vis_rec
                )

        # ==================== CASE B: 100% UNAMBIGUOUS DIRECT QUERIES ====================
        # Explicit single scalar metrics
        if any(w in q_lower for w in ["total revenue", "total sales", "how many", "count of", "average price", "avg rating", "total spend"]):
            if "customer" in q_lower and ("count" in q_lower or "how many" in q_lower):
                sql = "SELECT COUNT(*) AS total_customers\nFROM customers;"
                explanation = "Counts the total number of customers registered in the database."
            elif "completed" in q_lower or "order" in q_lower:
                sql = "SELECT SUM(order_amount) AS total_revenue\nFROM orders\nWHERE order_status = 'COMPLETED';"
                explanation = "Sums the total order amount for all completed transactions."
            elif "total_spend" in target_cols or "spend" in q_lower:
                sql = f"SELECT SUM(total_spend) AS total_revenue\nFROM {target_table};"
                explanation = "Calculates total customer lifetime spend across the database."
            elif "average" in q_lower or "avg" in q_lower:
                num_col = next((c for c in target_cols if "price" in c or "spend" in c or "amount" in c or "rating" in c), "customer_id")
                sql = f"SELECT ROUND(AVG({num_col}), 2) AS average_{num_col}\nFROM {target_table};"
                explanation = f"Calculates the average {num_col} across all records."
            else:
                sql = f"SELECT COUNT(*) AS total_records\nFROM {target_table};"
                explanation = f"Calculates total count in {target_table}."

            return GenerateSqlResponse(
                status="success",
                is_ambiguous=False,
                sql_query=sql,
                explanation=explanation,
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=False,
                    reason="Single scalar metric is best displayed as a metric card."
                )
            )

        # Direct product ranking (rating / price / stock)
        if "product" in q_lower and ("rating" in q_lower or "price" in q_lower or "stock" in q_lower):
            sort_col = "rating" if "rating" in q_lower else ("price" if "price" in q_lower else "stock_quantity")
            sql = f"SELECT product_name, {sort_col}, category, price\nFROM products\nORDER BY {sort_col} DESC\nLIMIT 10;"
            return GenerateSqlResponse(
                status="success",
                is_ambiguous=False,
                sql_query=sql,
                explanation=f"Selects top 10 products ranked by {sort_col} descending.",
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=True,
                    chart_type="bar",
                    title=f"Top Products by {sort_col.title()}",
                    x_axis_column="product_name",
                    y_axis_column=sort_col,
                    reason=f"Bar chart visualizes comparison of products by {sort_col}."
                )
            )

        # Category / Country distribution
        if "category" in q_lower or "by country" in q_lower:
            group_col = "category" if "category" in target_cols else "country"
            sql = f"SELECT {group_col}, COUNT(*) AS total_metric\nFROM {target_table}\nGROUP BY {group_col}\nORDER BY total_metric DESC;"
            return GenerateSqlResponse(
                status="success",
                is_ambiguous=False,
                sql_query=sql,
                explanation=f"Aggregates total volume grouped by {group_col}.",
                visualization_recommendation=VisualizationRecommendation(
                    render_chart=True,
                    chart_type="pie",
                    title=f"Distribution by {group_col.title()}",
                    x_axis_column=group_col,
                    y_axis_column="total_metric",
                    reason="Pie chart illustrates proportional breakdown across categories."
                )
            )

        # Fallback direct select
        cols_to_show = target_cols[:5] if target_cols else ["*"]
        sql = f"SELECT {', '.join(cols_to_show)}\nFROM {target_table}\nLIMIT 20;"
        return GenerateSqlResponse(
            status="success",
            is_ambiguous=False,
            sql_query=sql,
            explanation=f"Query selects {', '.join(cols_to_show)} from {target_table} with a limit of 20.",
            visualization_recommendation=VisualizationRecommendation(
                render_chart=False,
                reason="Data displayed as table (Visualization not applicable)."
            )
        )

    async def refine_sql(
        self,
        schema: DatabaseSchema,
        previous_sql: str,
        refinement_prompt: str,
        original_question: Optional[str] = None,
        conversation_history: Optional[List[Dict[str, str]]] = None
    ) -> RefineSqlResponse:
        """
        Iteratively modifies previous SQL query based on follow-up user prompt.
        """
        dialect = self._resolve_dialect(schema)
        system_prompt = build_sql_generator_system_prompt(dialect)

        if self.is_live and self._client:
            try:
                prompt = f"""DATABASE SCHEMA ({dialect}):
{schema.ddl_summary}

PREVIOUS SQL QUERY:
```sql
{previous_sql}
```

ORIGINAL QUESTION:
{original_question or 'N/A'}

USER FOLLOW-UP REFINEMENT:
"{refinement_prompt}"

INSTRUCTIONS:
Modify the PREVIOUS SQL QUERY in valid {dialect} syntax to incorporate the user's follow-up prompt using ONLY the columns in DATABASE SCHEMA.
Return ONLY valid JSON:
{{
  "sql_query": "Updated SQL query here",
  "explanation": "Clear explanation of how the query was modified",
  "refinement_applied": "{refinement_prompt}",
  "visualization_recommendation": {{
    "render_chart": true,
    "chart_type": "bar",
    "title": "Updated Query Chart",
    "x_axis_column": "x_col",
    "y_axis_column": "y_col",
    "reason": "Why this chart fits the updated query"
  }}
}}
"""
                loop = asyncio.get_event_loop()
                response = await loop.run_in_executor(
                    None,
                    lambda: self._client.models.generate_content(
                        model=self.model,
                        contents=f"{system_prompt}\n\n---\n{prompt}"
                    )
                )
                parsed = self._extract_json(response.text)
                if parsed and "sql_query" in parsed:
                    vis_rec = self._parse_visualization_recommendation(parsed.get("visualization_recommendation"))
                    return RefineSqlResponse(
                        sql_query=parsed["sql_query"].strip(),
                        explanation=parsed.get("explanation", "Query refined successfully."),
                        refinement_applied=refinement_prompt,
                        visualization_recommendation=vis_rec
                    )
            except Exception as e:
                print(f"[TextToSqlEngine] Live Gemini refinement error: {e}. Falling back to heuristic refinement.")

        # Heuristic refinement fallback
        return self._heuristic_refine(schema, previous_sql, refinement_prompt)

    def _extract_json(self, raw_text: str) -> Optional[Dict[str, Any]]:
        if not raw_text:
            return None
        cleaned = raw_text.strip()
        match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
        if match:
            cleaned = match.group(1)
        else:
            first_brace = cleaned.find("{")
            last_brace = cleaned.rfind("}")
            if first_brace != -1 and last_brace != -1:
                cleaned = cleaned[first_brace:last_brace + 1]

        try:
            return json.loads(cleaned)
        except Exception:
            return None

    def _parse_visualization_recommendation(self, vis_dict: Optional[Dict[str, Any]]) -> VisualizationRecommendation:
        if not vis_dict or not isinstance(vis_dict, dict):
            return VisualizationRecommendation(
                render_chart=False,
                reason="Data displayed as table (Visualization not applicable)."
            )
        return VisualizationRecommendation(
            render_chart=bool(vis_dict.get("render_chart", False)),
            chart_type=vis_dict.get("chart_type", "bar"),
            title=vis_dict.get("title"),
            x_axis_column=vis_dict.get("x_axis_column"),
            y_axis_column=vis_dict.get("y_axis_column"),
            reason=vis_dict.get("reason", "Data displayed as table (Visualization not applicable).")
        )

    def _heuristic_refine(
        self,
        schema: DatabaseSchema,
        previous_sql: str,
        refinement_prompt: str
    ) -> RefineSqlResponse:
        """Heuristically applies user follow-up prompt modifications to existing SQL."""
        prompt_lower = refinement_prompt.lower()
        updated_sql = previous_sql.strip().rstrip(";")

        all_cols = [c.name for t in schema.tables for c in t.columns]
        date_col = next((c for c in all_cols if "date" in c.lower() or "created" in c.lower()), "created_at")

        if "date" in prompt_lower and "desc" in prompt_lower:
            if "ORDER BY" in updated_sql.upper():
                updated_sql = re.sub(r"ORDER BY\s+[^\n;]+", f"ORDER BY {date_col} DESC", updated_sql, flags=re.IGNORECASE)
            else:
                if "LIMIT" in updated_sql.upper():
                    updated_sql = re.sub(r"LIMIT", f"ORDER BY {date_col} DESC\nLIMIT", updated_sql, flags=re.IGNORECASE)
                else:
                    updated_sql += f"\nORDER BY {date_col} DESC"
            explanation = f"Updated ordering clause to sort by {date_col} descending."
            vis_rec = VisualizationRecommendation(
                render_chart=True,
                chart_type="line",
                title="Trend Sorted by Date Descending",
                x_axis_column=date_col,
                y_axis_column=next((c for c in all_cols if "amount" in c or "spend" in c or "price" in c), None),
                reason="Line chart shows progression across dates."
            )

        elif "limit" in prompt_lower:
            limit_match = re.search(r"\b(\d+)\b", prompt_lower)
            lim_num = limit_match.group(1) if limit_match else "5"
            if "LIMIT" in updated_sql.upper():
                updated_sql = re.sub(r"LIMIT\s+\d+", f"LIMIT {lim_num}", updated_sql, flags=re.IGNORECASE)
            else:
                updated_sql += f"\nLIMIT {lim_num}"
            explanation = f"Adjusted result row limit to {lim_num}."
            vis_rec = VisualizationRecommendation(
                render_chart=True,
                chart_type="bar",
                title=f"Top {lim_num} Results",
                x_axis_column=next((c for c in all_cols if "name" in c), all_cols[0]),
                y_axis_column=next((c for c in all_cols if "spend" in c or "amount" in c or "price" in c), None),
                reason=f"Bar chart visualizes top {lim_num} items."
            )

        elif "active" in prompt_lower:
            if "WHERE" in updated_sql.upper():
                updated_sql = re.sub(r"WHERE\s+", "WHERE status = 'ACTIVE' AND ", updated_sql, flags=re.IGNORECASE)
            else:
                updated_sql = re.sub(r"FROM\s+(\w+)", r"FROM \1\nWHERE status = 'ACTIVE'", updated_sql, flags=re.IGNORECASE)
            explanation = "Added filter condition: status = 'ACTIVE'."
            vis_rec = VisualizationRecommendation(
                render_chart=False,
                reason="Filtered data displayed as table."
            )

        else:
            explanation = f"Applied refinement: '{refinement_prompt}'."
            vis_rec = VisualizationRecommendation(
                render_chart=False,
                reason="Data displayed as table (Visualization not applicable)."
            )

        if not updated_sql.endswith(";"):
            updated_sql += ";"

        return RefineSqlResponse(
            sql_query=updated_sql,
            explanation=explanation,
            refinement_applied=refinement_prompt,
            visualization_recommendation=vis_rec
        )


text_to_sql_engine = TextToSqlEngine()
