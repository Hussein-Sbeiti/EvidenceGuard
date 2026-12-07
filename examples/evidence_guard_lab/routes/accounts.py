"""Request entry points: intentionally missing validation and authentication."""
from services import find_accounts, calculate_expression


def search_accounts(request):
    name = request.args.get('name', '')
    return find_accounts(name)


def calculate(request):
    expression = request.args.get('expression', '2 + 2')
    return {'result': str(calculate_expression(expression))}
