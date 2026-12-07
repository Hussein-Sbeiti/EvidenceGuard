import sqlite3
from settings import DEMO_USERS


def execute_query(query):
    connection = sqlite3.connect(':memory:')
    try:
        connection.execute('CREATE TABLE accounts (id INTEGER, name TEXT, password TEXT)')
        connection.executemany('INSERT INTO accounts VALUES (?, ?, ?)', DEMO_USERS)
        # Intentionally vulnerable query arrives through services and queries.
        cursor = connection.execute(query)
        return cursor.fetchall()
    finally:
        connection.close()
