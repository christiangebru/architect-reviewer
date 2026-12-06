import sqlite3


def list_orders():
    connection = sqlite3.connect(":memory:")
    return connection.execute("select 1").fetchall()
