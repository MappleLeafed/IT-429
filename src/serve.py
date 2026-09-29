"""
Runs a Flask app for the demo.

Uses waitress when it is installed: it keeps HTTP connections alive, which the
Flask development server does not. Without keep-alive every poll from the
browser and the device agents opens a new TCP connection, and on Windows the
closed ones pile up until no local ports are left (ERR_ADDRESS_IN_USE).
"""


def serve(app, port, debug=False):
    if not debug:
        try:
            from waitress import serve as waitress_serve
        except ImportError:
            print("[!] waitress is not installed (pip install waitress); using the Flask dev server")
        else:
            # Long-polling receivers each hold a thread for a few seconds
            waitress_serve(app, host='0.0.0.0', port=port, threads=48, ident='metaverse-auth')
            return
    app.run(host='0.0.0.0', port=port, debug=debug, threaded=True)
