// Session-only. Page messages may include profile names and never go to the OS.
export interface Notice {
  id: number;
  at: number;
  message: string;
  source: "app" | "vpn";
  read: boolean;
}

let sequence = 0;
let items: readonly Notice[] = [];
const listeners = new Set<() => void>();

function replace(next: readonly Notice[]) {
  items = next;
  listeners.forEach(listener => listener());
}

export function notify(message: string, source: Notice["source"] = "app") {
  if (!message.trim()) return;
  replace([{ id: ++sequence, at: Date.now(), message: message.slice(0, 2048), source, read: false },
    ...items.slice(0, 49)]);
}

export const inbox = {
  subscribe(listener: () => void) {
    listeners.add(listener);
    return () => { listeners.delete(listener); };
  },
  snapshot: () => items,
  read: () => replace(items.map(item => ({ ...item, read: true }))),
  setRead: (id: number, read: boolean) =>
    replace(items.map(item => item.id === id ? { ...item, read } : item)),
  remove: (id: number) => replace(items.filter(item => item.id !== id)),
  clear: () => replace([]),
};
