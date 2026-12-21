---
name: realtime-audit
description: Fix recipes and the method for checking live updates in an AI-built app (Supabase Realtime broadcast / presence / postgres_changes, socket.io, Flask-SocketIO, Pusher, Firebase) so that only the owner receives their events. Use when realtime-leak-guard blocks an edit, when building notifications, chat, "task finished" updates or live dashboards, or when the user asks whether other users can see their users' live data.
---

# Realtime audit: who receives this event?

The lesson from the Gemini chat-titles leak (Paul Koeck, published 19 Dec 2026): Gemini's live-update feed matched events by a path that contained the user's ID. A signed-out browser left the user-ID filter out and received chat titles from other accounts. The ID was a **filter** (what the browser asked for), not an **access check** (what the server allows). Google fixed it and paid a $31,337 reward.

Every live feed needs a server-side answer to: *may THIS signed-in user receive THIS event?*

## The 7-point checklist

1. **Per-user topics are private.** Supabase: `supabase.channel(topic, { config: { private: true } })` and "Allow public access" OFF in Realtime Settings. Pusher: `private-` channels.
2. **The server decides who joins.** An RLS policy on `realtime.messages`, an `io.use` auth middleware + a membership check before `join()`, or a Pusher auth endpoint that checks ownership. Never a room name taken from the client as-is.
3. **Database changes go through RLS.** Tables you stream with `postgres_changes` have RLS on and a SELECT policy for the owner. The `filter:` option is not security. DELETE events are not checked by RLS.
4. **No content in names.** Topic, room and channel names hold opaque IDs, never titles, prompts or emails.
5. **No broadcast to everyone.** `io.emit` / `wss.clients.forEach(send)` only for public data; user data goes to the owner's room.
6. **Rules are closed by default.** Firebase: no `allow read: if true`, no `".read": true`.
7. **The three-browser test passes.** Owner, a second account, signed out: the owner receives the event, the other two do not.

## Fix recipes

### Supabase Realtime: private channel + policy
Client:
```ts
const channel = supabase.channel(`tasks:${user.id}`, { config: { private: true } })
  .on('broadcast', { event: 'task_update' }, ({ payload }) => onUpdate(payload))
  .subscribe()
```
Migration (do NOT add `alter table realtime.messages enable row level security`: RLS is already on and the statement fails with "must be owner"):
```sql
create policy "owner can receive own task updates"
on realtime.messages for select to authenticated
using ( realtime.topic() = 'tasks:' || (select auth.uid())::text );

create policy "owner can send to own topic"
on realtime.messages for insert to authenticated
with check ( realtime.topic() = 'tasks:' || (select auth.uid())::text );
```
Then Dashboard → Realtime → Settings → turn OFF "Allow public access".

### Supabase postgres_changes: RLS decides
```sql
alter table public.messages enable row level security;
create policy "owner reads own messages" on public.messages
for select to authenticated using ( (select auth.uid()) = user_id );
```
Keep the client `filter` for efficiency if you like; it is not the protection. Do not send private data in DELETE events.

### socket.io: identity from the server, check before join
```js
io.use(async (socket, next) => {
  const user = await verifySession(socket.handshake.auth.token)   // your auth
  if (!user) return next(new Error('unauthorized'))
  socket.data.user = user
  next()
})
io.on('connection', (socket) => {
  socket.join(`user:${socket.data.user.id}`)                      // from the session, not the client
  socket.on('chat:open', async ({ chatId }) => {
    if (!(await canJoinChat(socket.data.user.id, chatId))) return  // membership check
    socket.join(`chat:${chatId}`)
  })
})
// send to the owner only
io.to(`user:${ownerId}`).emit('task:update', { taskId, status })
```

### Flask-SocketIO
```python
@socketio.on("connect")
def on_connect():
    if not current_user.is_authenticated:
        return False
    join_room(f"user:{current_user.id}")

socketio.emit("task_update", payload, to=f"user:{owner_id}")
```

### Pusher
Subscribe to `private-user-${id}`; in your `/pusher/auth` endpoint, refuse unless `channel_name === 'private-user-' + session.user.id`.

### Firebase
```
match /chats/{chatId} {
  allow read: if request.auth != null && request.auth.uid == resource.data.ownerId;
}
```
Rules are not filters: a listener on the whole collection is now rejected. Query by owner (`where('ownerId', '==', uid)`) instead of loosening the rule back to `request.auth != null` (that lets ANY signed-in user read everyone's chats). Replace the console's test-mode rule (`if request.time < ...`) before launch.

## The three-browser test (the part a scanner cannot do)
1. Browser A: sign in as the owner. Browser B: a different account. Browser C: a private window, signed out.
2. In A, B and C open the page that listens (or a dev-tools snippet that subscribes to the same topic / room / path A uses).
3. In A, trigger the event (finish a task, rename a chat, send a message).
4. Pass = A receives it, B and C receive nothing. If A also receives nothing, the test proves nothing (the feed may be offline): fix the feed and run it again.
5. Repeat with B and C asking for A's topic by name (copy it from A's network tab). They must be refused or stay silent.
