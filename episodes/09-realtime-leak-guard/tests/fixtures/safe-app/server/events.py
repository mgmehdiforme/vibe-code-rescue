from flask import session
from flask_socketio import SocketIO, join_room

socketio = SocketIO()


@socketio.on("connect")
def on_connect():
    join_room(f"user:{session['user_id']}")


def notify(chat):
    socketio.emit("chat_title", {"title": chat.title}, to=f"user:{chat.user_id}")
