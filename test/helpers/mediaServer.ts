import type { JoinRoomOptions, MediaRoom, MediaServer, RoomEndReason } from '../../src/calls/mediaServer.js';
import type { GroupCallDirectory } from '../../src/index.js';
import { serverGroupCalls } from '../../src/index.js';
import { InMemoryCallLinks } from '../../src/server/callLinks.js';
import { GroupCallService } from '../../src/server/groupCalls.js';
import type { CallRooms } from '../../src/server/index.js';

type Source = Parameters<MediaRoom['setTrack']>[0];
const hex = (key: Uint8Array) => Buffer.from(key).toString('hex');

/** One user's side of a room. Remembers every key, so that a test can say who can decrypt what. */
class FakeRoom implements MediaRoom {
  /** What the user encrypts with now, and everything they used before */
  readonly used: string[] = [];
  readonly keysOf = new Map<string, Map<number, string>>();
  readonly tracks = new Map<Source, MediaStreamTrack>();
  index = -1;
  constructor(readonly server: FakeMediaServer, readonly name: string, readonly options: JoinRoomOptions) {}

  async setTrack(source: Source, track: MediaStreamTrack | null) {
    if (this.used.length === 0) throw new Error('Something was sent before there was a key');
    if (track) this.tracks.set(source, track);
    else this.tracks.delete(source);
    this.server.tell(this);
  }
  async setKey(userId: string, index: number, key: Uint8Array) {
    if (key.length !== 32) throw new Error('Not a key');
    if (userId === this.options.userId) {
      this.used.push(hex(key));
      this.index = index;
    }
    this.keysOf.set(userId, (this.keysOf.get(userId) ?? new Map()).set(index, hex(key)));
  }
  readonly qualities: Array<[string, string, string]> = [];
  setQuality(userId: string, source: string, quality: string) { this.qualities.push([userId, source, quality]); }
  async sendData(data: Uint8Array) {
    this.server.data.push(data);
    if (this.server.losesData) return;
    for (const other of this.server.others(this)) other.options.handlers.data(this.options.userId, data);
  }
  async leave() { this.server.exit(this); }
  get media() {
    const isOn = (source: Source) => this.tracks.get(source)?.enabled ?? false;
    const state = { microphone: isOn('microphone'), camera: isOn('camera'), screen: isOn('screen'), screenAudio: isOn('screenAudio') };
    return { state, tracks: Object.fromEntries(this.tracks) };
  }
}

/** A media server in memory. Does what it is told, but a test can also make it lie. */
export class FakeMediaServer implements MediaServer {
  supported = true;
  /** Whether it loses what is sent with `sendData()`, as LiveKit does for those whose data channel is not open yet */
  losesData = false;
  /** Everything it passed on with `sendData()` */
  readonly data: Uint8Array[] = [];
  readonly rooms = new Map<string, FakeRoom[]>();
  readonly hosts = new Set<string>();
  /** What `CallRooms.setNote()` saved, by the address of the room */
  readonly notes = new Map<string, string>();
  isSupported() { return this.supported; }

  async join(options: JoinRoomOptions) {
    if (options.token !== `token for ${options.userId}`) throw new Error('Wrong token');
    const others = this.rooms.get(options.url) ?? [];
    const before = others.find((other) => other.options.userId === options.userId);
    if (before) this.end(before, 'replaced');
    const room = new FakeRoom(this, options.url, options);
    for (const other of this.others(room)) {
      other.options.handlers.joined(options.userId);
      options.handlers.joined(other.options.userId);
      options.handlers.media(other.options.userId, other.media);
    }
    this.rooms.set(options.url, [...(this.rooms.get(options.url) ?? []), room]);
    const note = this.notes.get(options.url);
    if (note) options.handlers.note(note);
    options.handlers.connected(true);
    return room;
  }
  others(room: FakeRoom) { return (this.rooms.get(room.name) ?? []).filter((other) => other !== room); }
  tell(room: FakeRoom) { for (const other of this.others(room)) other.options.handlers.media(room.options.userId, room.media); }
  exit(room: FakeRoom) {
    if (!this.rooms.get(room.name)?.includes(room)) return;
    this.rooms.set(room.name, this.others(room));
    if (this.rooms.get(room.name)!.length === 0) this.notes.delete(room.name);
    for (const other of this.others(room)) other.options.handlers.left(room.options.userId);
  }
  end(room: FakeRoom, reason: RoomEndReason) {
    this.exit(room);
    room.options.handlers.ended(reason);
  }
  find(groupId: string, userId: string) {
    return this.rooms.get(`wss://media/${groupId}`)?.find(({ options }) => options.userId === userId);
  }
  /** Whether someone could decrypt what someone else sends now, with any key they ever got */
  canHear(listener: FakeRoom, speaker: FakeRoom) {
    return [...(listener.keysOf.get(speaker.options.userId)?.values() ?? [])].includes(speaker.used.at(-1)!);
  }

  /** The real service of a server, with these rooms. Knows who is in which group. */
  service(getMembers: (groupId: string) => Promise<string[] | undefined>) {
    const urlOf = (room: string) => room.replace(/^chatly(-breakout)?:/, 'wss://media/');
    const people = (room: string) => [...(this.rooms.get(urlOf(room)) ?? [])];
    const rooms: CallRooms = {
      createAccess: (room, userId) => ({ url: urlOf(room), token: `token for ${userId}` }),
      participants: async (room) => people(room).map(({ options }) => options.userId),
      remove: async (room, userId) => people(room).filter(({ options }) => options.userId === userId).forEach((one) => this.end(one, 'removed')),
      mute: async (room, userId, source) => people(room).filter(({ options }) => options.userId === userId).forEach(({ options }) => options.handlers.muted(source)),
      close: async (room) => people(room).forEach((one) => this.end(one, 'closed')),
      note: async (room) => this.notes.get(urlOf(room)),
      setNote: async (room, note) => {
        this.notes.set(urlOf(room), note);
        for (const { options } of people(room)) options.handlers.note(note);
      },
    };
    const service = new GroupCallService(rooms, getMembers, (error) => { throw error; }, (_, userId) => this.hosts.has(userId), new InMemoryCallLinks());
    return { service, directoryOf: (userId: string) => serverGroupCalls({ request: (request) => service.handle(userId, request as never) }) };
  }

  /** What `serverGroupCalls()` would be, without guests. */
  directory(userId: string): GroupCallDirectory {
    return {
      join: async (groupId) => ({ url: `wss://media/${groupId}`, token: `token for ${userId}`, isHost: this.hosts.has(userId) }),
      control: async (groupId, control) => {
        if (!this.hosts.has(userId)) throw new Error('Only a host can do this');
        const all = [...(this.rooms.get(`wss://media/${groupId}`) ?? [])];
        for (const room of all) {
          const { userId: id, handlers } = room.options;
          if (control.type === 'lock') handlers.note(JSON.stringify({ isLocked: control.isLocked, removed: [] }));
          else if (control.type === 'recording') handlers.note(JSON.stringify({ isRecordingForbidden: !control.isAllowed }));
          else if (control.type === 'end') this.end(room, 'closed');
          else if (control.type === 'remove') { if (id === control.userId) this.end(room, 'removed'); }
          else if (control.type === 'mute' && (control.userId ? control.userId === id : !this.hosts.has(id))) handlers.muted(control.source);
        }
      },
      participants: async (groupId) => (this.rooms.get(`wss://media/${groupId}`) ?? []).map(({ options }) => options.userId),
    } as Partial<GroupCallDirectory> as GroupCallDirectory;
  }
}
export type { FakeRoom };
