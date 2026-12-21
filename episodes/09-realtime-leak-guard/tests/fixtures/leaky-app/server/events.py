from flask_socketio import SocketIO, join_room

socketio = SocketIO()


@socketio.on("join")
def on_join(data):
    join_room(data["room"])


def notify(chat):
    socketio.emit("chat_title", {"title": chat.title, "user_id": chat.user_id})
