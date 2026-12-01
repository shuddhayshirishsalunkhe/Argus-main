from typing import Dict, Any, List
from text_to_sql.models import DatabaseSchema, TableSchema, TableColumn, ForeignKey
from text_to_sql.db_manager import init_sample_database, generate_dataset_overview


def get_sample_ecommerce_schema(db_id: str = "ecommerce_sample") -> DatabaseSchema:
    """
    Returns a rich, multi-table e-commerce schema specifically configured
    to demonstrate query ambiguity evaluation (e.g. 'best customer' -> spend vs orders;
    'top products' -> rating vs price vs sales). Also seeds the local database with rows.
    """
    # Seed the sample database on disk for live execution
    init_sample_database(db_id)

    customers = TableSchema(
        name="customers",
        columns=[
            TableColumn(name="customer_id", type="INTEGER", primary_key=True, not_null=True),
            TableColumn(name="full_name", type="TEXT", not_null=True),
            TableColumn(name="email", type="TEXT", not_null=True),
            TableColumn(name="total_spend", type="REAL"),
            TableColumn(name="order_count", type="INTEGER"),
            TableColumn(name="status", type="TEXT"),
            TableColumn(name="country", type="TEXT"),
            TableColumn(name="created_at", type="DATE"),
        ],
        foreign_keys=[]
    )

    orders = TableSchema(
        name="orders",
        columns=[
            TableColumn(name="order_id", type="INTEGER", primary_key=True, not_null=True),
            TableColumn(name="customer_id", type="INTEGER", not_null=True),
            TableColumn(name="order_date", type="DATE"),
            TableColumn(name="order_amount", type="REAL"),
            TableColumn(name="order_status", type="TEXT"),
            TableColumn(name="payment_method", type="TEXT"),
        ],
        foreign_keys=[
            ForeignKey(table="customers", from_column="customer_id", to_column="customer_id")
        ]
    )

    products = TableSchema(
        name="products",
        columns=[
            TableColumn(name="product_id", type="INTEGER", primary_key=True, not_null=True),
            TableColumn(name="product_name", type="TEXT", not_null=True),
            TableColumn(name="category", type="TEXT"),
            TableColumn(name="price", type="REAL"),
            TableColumn(name="stock_quantity", type="INTEGER"),
            TableColumn(name="rating", type="REAL"),
        ],
        foreign_keys=[]
    )

    ddl = """CREATE TABLE customers (
    customer_id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    total_spend REAL,
    order_count INTEGER,
    status TEXT,
    country TEXT,
    created_at DATE
);

CREATE TABLE orders (
    order_id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL,
    order_date DATE,
    order_amount REAL,
    order_status TEXT,
    payment_method TEXT,
    FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
);

CREATE TABLE products (
    product_id INTEGER PRIMARY KEY,
    product_name TEXT NOT NULL,
    category TEXT,
    price REAL,
    stock_quantity INTEGER,
    rating REAL
);"""

    schema = DatabaseSchema(
        db_id=db_id,
        database_type="sqlite",
        database_name="ecommerce_sample.db",
        tables=[customers, orders, products],
        ddl_summary=ddl,
        table_count=3,
        column_count=20
    )
    schema.dataset_overview = generate_dataset_overview(db_id, schema)
    return schema
