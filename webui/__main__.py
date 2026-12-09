import os

from .app import create_app


def main():
    port = int(os.environ.get("JANITOR_PORT", "8080"))
    app = create_app()
    print(f"aws-janitor web UI (read-only) running at http://127.0.0.1:{port}")
    # 127.0.0.1 means only this computer can open it. Never change this to 0.0.0.0.
    app.run(host="127.0.0.1", port=port, debug=False)


if __name__ == "__main__":
    main()
