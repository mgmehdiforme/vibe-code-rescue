import { createClient } from '@supabase/supabase-js'

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!)

export function watchMyTasks(userId: string, onUpdate: (p: unknown) => void) {
  return supabase
    .channel(`tasks:${userId}`, { config: { private: true } })
    .on('broadcast', { event: 'task_update' }, ({ payload }) => onUpdate(payload))
    .subscribe()
}

export function watchLobby() {
  return supabase.channel('lobby').on('presence', { event: 'sync' }, () => {}).subscribe()
}

export function watchMessages() {
  return supabase
    .channel('messages-feed')
    .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'messages' }, () => {})
    .subscribe()
}

export const label = ['a', 'b'].join(', ')
