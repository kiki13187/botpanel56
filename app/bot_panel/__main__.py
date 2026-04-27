import os

from .app import create_app, create_socketio


def main() -> None:
    app = create_app()
    socketio = create_socketio(app)

    port = int(os.getenv("PANEL_PORT", "8080"))
    socketio.run(app, host="0.0.0.0", port=port)


if __name__ == "__main__":
    main()

