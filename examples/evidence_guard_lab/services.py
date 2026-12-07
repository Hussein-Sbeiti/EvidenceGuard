"""An extra service layer makes the vulnerable paths span multiple files."""
from db import execute_query
from queries import account_query
from commands import render_report


def find_accounts(name):
    query = account_query(name)
    return execute_query(query)


def calculate_expression(expression):
    # Intentionally vulnerable: never evaluate user input in a real app.
    return eval(expression)


def generate_report(label):
    return render_report(label)
