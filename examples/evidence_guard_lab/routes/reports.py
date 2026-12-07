from services import generate_report


def run_report(request):
    label = request.args.get('label', 'demo')
    return {'report': generate_report(label)}
