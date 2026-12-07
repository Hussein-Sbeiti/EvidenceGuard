"""Intentionally unsafe query builder: use bound parameters in production."""


def account_query(name):
    return "SELECT id, name, password FROM accounts WHERE name = '" + name + "'"
