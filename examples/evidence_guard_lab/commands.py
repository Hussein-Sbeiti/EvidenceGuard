import subprocess


def render_report(label):
    # Intentionally unsafe: user data becomes shell syntax.
    command = 'printf "Report: %s" ' + label
    return subprocess.check_output(command, shell=True, text=True, timeout=2)
