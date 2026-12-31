import { EventEmitter } from "events";
import { EVENTS } from "../constants.js";
import { generateUUID } from "../crypto/uuid.js";
import type { ChatSDK, GroupCallDirectory, GroupCallKnock, ReceivedCallSignal } from "../index.js";
import type { SDKError } from "../utils/errors.js";
import { ConfigError, SessionError, ValidationError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";
import { Call } from "./call.js";
import type { CallEndReason } from "./call.js";
import { GroupCall } from "./groupCall.js";
import { GroupCallWatcher } from "./groupCallWatcher.js";
import { LocalMedia } from "./localMedia.js";
import { MediaError } from "./media.js";
import type { MediaServer } from "./mediaServer.js";
import type { CallSignal } from "./signals.js";
import { TabChannel } from "./tabs.js";

export interface CallManagerOptions {
  /**
   * Whether a contact may call this user. If not, the call is ignored, and the caller hears
   * nothing. Default: everyone whom the server lets through may.
   */
  allowCall?: (contactId: string) => boolean | Promise<boolean>;
  /** How long to call before giving up, in ms. Default: 45 seconds. */
  ringTimeout?: number;
  /**
   * STUN and TURN servers, or a function that is asked for every call, such as
   * `serverIceServers(transport)`. Without them, calls work only in the same network.
   */
  iceServers?: RTCIceServer[] | (() => RTCIceServer[] | Promise<RTCIceServer[]>);
  /**
   * Send everything through a TURN server, so that the other person does not see this
   * user's IP address. Calls fail if there is none. Default: false.
   */
  relayOnly?: boolean;
  /** The media server for group calls, such as `new LiveKitMediaServer()`. */
  mediaServer?: MediaServer;
  /** Asks your server about group calls, such as `serverGroupCalls(transport)`. */
  groupCalls?: GroupCallDirectory;
}

export interface CallOptions {
  /** Tell the contact that this is a video call. Does not turn the camera on. Default: false */
  video?: boolean;
  /** Go on with the microphone and camera of a preview */
  local?: LocalMedia;
}

export interface LinkOptions {
  /** What the others see. Up to 80 characters */
  name: string;
  /** Go on with the microphone and camera of a preview */
  local?: LocalMedia;
  /** Stops asking */
  signal?: AbortSignal;
  /** `not-started` while nobody is in the call, then `waiting` until a host decides */
  onStatus?: (status: "not-started" | "waiting") => void;
}

/** A call that came while the user could not answer it. */
export interface MissedCall {
  /** The same in every tab, so that an app can store it once */
  callId: string;
  contactId: string;
  video: boolean;
}

/** An invite that does not ring yet, because it can be old. */
interface Invite {
  callId: string;
  contactId: string;
  video: boolean;
  timer: ReturnType<typeof setTimeout>;
  /** Whether `allowCall` and the other tabs agreed, and whether the caller confirmed. It rings after both */
  isAllowed: boolean;
  isConfirmed: boolean;
}

const RING_TIMEOUT = 45_000;
/** How long the caller has to confirm that they are still calling */
const CONFIRM_TIMEOUT = 10_000;
/** A signal that could not be sent is tried again for this long */
const SEND_TIMEOUT = 15_000;
const SEND_RETRY_DELAY = 1000;
/** How long another tab has to say that the user is in a call there */
const TAB_DELAY = 100;
const MAX_INVITES = 20;
const MAX_FINISHED = 200;
/** How often to ask whether a host let the user in */
const KNOCK_INTERVAL = 4_000;
/** Between telling two members about a group call. Half of what the server allows, so that keys get through */
const ANNOUNCE_DELAY = 200;

/**
 * Makes and receives calls. Create one per `ChatSDK`, after `setCurrentUser()`.
 *
 * Events:
 * - `incoming` with a `Call` that rings on this device
 * - `missed` with a `MissedCall`, also for calls while the user was offline
 *
 * - `group-call` with a `GroupCallInfo`, when a member starts the call of a group, and while it
 *   goes on when someone comes or goes. It also comes for the user's own call
 *
 * With several tabs, a call rings in all of them, and stops when one answers.
 */
export class CallManager extends EventEmitter {
  private readonly userId: string;
  private readonly invites = new Map<string, Invite>();
  /** The calls that ring or go on in this tab. At most one is not an incoming, ringing one */
  private readonly calls = new Set<Call>();
  private groupCall: GroupCall | undefined;
  private readonly servers = new WeakMap<Call | GroupCall, Promise<RTCIceServer[]>>();
  private readonly timers = new Map<Call, ReturnType<typeof setTimeout>>();
  /** Signals are sent one after the other, per call and contact */
  private readonly sending = new Map<string, Promise<void>>();
  /** IDs of calls that are over, so that late signals do not start them again */
  private readonly finished = new Set<string>();
  private readonly tabs: TabChannel | undefined;
  private readonly watcher: GroupCallWatcher | undefined;
  private closed = false;
  private readonly groupChanged = () => this.groupCall?.check();

  constructor(
    private readonly sdk: ChatSDK,
    private readonly options: CallManagerOptions = {}
  ) {
    super();
    const { userId, lockName } = sdk.callContext();
    this.userId = userId;
    if (options.groupCalls) {
      this.watcher = new GroupCallWatcher(options.groupCalls, (info) => this.emit("group-call", info));
    }
    // Only one tab can decrypt a signal, so it passes it on to the others
    if (lockName !== undefined) {
      this.tabs = new TabChannel(lockName, userId, (message) => {
        if (message.kind === "signal") this.receive(message.received, false);
        else this.answeredElsewhere(message.callId, message.missed);
      });
    }
    sdk.on(EVENTS.GROUP_UPDATED, this.groupChanged);
    sdk.on(EVENTS.GROUP_MEMBERS_CHANGED, this.groupChanged);
    sdk.onCallSignal((received) => {
      this.tabs?.post({ kind: "signal", received });
      this.receive(received, true);
    });
  }

  /** The call that the user is in, or is making. `undefined` while calls only ring. */
  get activeCall(): Call | undefined {
    return [...this.calls].find(({ direction, state }) => direction === "outgoing" || state !== "ringing");
  }

  /** The group call that the user is in, or is joining. */
  get activeGroupCall(): GroupCall | undefined {
    return this.groupCall;
  }

  /**
   * Who is in the call of a group now. Empty if there is none. While there is one, the event
   * `group-call` says when it changes. Ask for the user's groups when the app starts.
   */
  async groupCallParticipants(groupId: string): Promise<string[]> {
    if (!this.watcher || this.closed) throw new ConfigError("This needs the option groupCalls");
    return this.watcher.ask(groupId);
  }

  /**
   * Join the call of a group, or start it if there is none. The media is end-to-end
   * encrypted, or joining fails: there is no other way to take part.
   */
  async joinGroupCall(groupId: string, options: { local?: LocalMedia } = {}): Promise<GroupCall> {
    this.checkFree();
    const { mediaServer, groupCalls } = this.groupOptions();
    const { local = new LocalMedia() } = options;
    local.claim();
    const refused = new Set<string>();
    const getMembers = () => this.sdk.callMembers(this.userId, groupId, refused);
    const call = this.createGroupCall(groupId, local, groupCalls, getMembers);
    try {
      const members = await getMembers(); // Fails early, and asks about new members first
      const [access, configuration] = await Promise.all([groupCalls.join(groupId), this.configuration(call)]);
      const others = await groupCalls.participants(groupId);
      if (call.state !== "ended") await call.start(mediaServer, access, configuration);
      if (others.length === 0) void this.announce(call, members);
    } catch (error) {
      call.finish("failed");
      throw error;
    }
    if ((call.state as string) === "ended") throw new SessionError("The call ended", { reason: call.endReason });
    return call;
  }

  /**
   * Ask to join a call with a link, as someone who is not in the group. Resolves once a host
   * let the user in, and they are in the call. Rejects with the `code` `forbidden` in
   * `details` if the link is not valid or a host refused, and `locked` if the call is locked.
   *
   * The user is shown as a guest, under `name`. Before that, publish their keys with
   * `publishKeys()`.
   */
  async joinWithLink(linkId: string, options: LinkOptions): Promise<GroupCall> {
    this.checkFree();
    const { mediaServer, groupCalls } = this.groupOptions();
    const { name, signal, onStatus, local = new LocalMedia() } = options;
    let last: string | undefined;
    for (;;) {
      if (signal?.aborted) throw new SessionError("The user does not want to join anymore");
      const answer = await this.knock(groupCalls, linkId, name);
      if (signal?.aborted) throw new SessionError("The user does not want to join anymore");
      if (answer?.status === "member") return this.joinGroupCall(answer.groupId, { local });
      if (answer?.status === "admitted") return this.joinAsGuest(mediaServer, groupCalls, answer, local);
      if (answer && answer.status !== last) onStatus?.(answer.status);
      last = answer?.status ?? last;
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, KNOCK_INTERVAL);
        signal?.addEventListener("abort", () => { clearTimeout(timer); resolve(); }, { once: true });
      });
      if (this.closed) throw new SessionError("This CallManager is closed");
    }
  }

  /** `undefined` if it did not work, but may the next time. */
  private async knock(groupCalls: GroupCallDirectory, linkId: string, name: string): Promise<GroupCallKnock | undefined> {
    try {
      return await groupCalls.knock(linkId, name);
    } catch (error) {
      if ((error as Partial<SDKError> | undefined)?.retryable !== true) throw error;
      logger.warn("Could not ask to join a call, and tries again", error);
      return undefined;
    }
  }

  private async joinAsGuest(
    mediaServer: MediaServer,
    groupCalls: GroupCallDirectory,
    { groupId, introducerId, ...access }: Extract<GroupCallKnock, { status: "admitted" }>,
    local: LocalMedia
  ): Promise<GroupCall> {
    this.checkFree(); // Perhaps the user took another call while waiting
    local.claim();
    const call = this.createGroupCall(groupId, local, groupCalls, async () => [], introducerId);
    try {
      const configuration = await this.configuration(call);
      if (call.state !== "ended") await call.start(mediaServer, access, configuration);
    } catch (error) {
      call.finish("failed");
      throw error;
    }
    if ((call.state as string) === "ended") throw new SessionError("The call ended", { reason: call.endReason });
    return call;
  }

  private groupOptions(): { mediaServer: MediaServer; groupCalls: GroupCallDirectory } {
    const { mediaServer, groupCalls } = this.options;
    if (!mediaServer || !groupCalls) throw new ConfigError("Group calls need the options mediaServer and groupCalls");
    if (!mediaServer.isSupported()) {
      throw new MediaError("This browser cannot encrypt group calls end-to-end", "not-supported");
    }
    return { mediaServer, groupCalls };
  }

  private createGroupCall(
    groupId: string,
    local: LocalMedia,
    groupCalls: GroupCallDirectory,
    members: () => Promise<string[]>,
    introducerId?: string,
    main?: GroupCall
  ): GroupCall {
    const { userId } = this;
    const callId = generateUUID(); // Names the encryption sessions in which this user sends keys
    const contacts = new Set<string>();
    const call = new GroupCall(groupId, userId, local, {
      members,
      send: (contactId, signal, identityKey) => {
        contacts.add(contactId);
        return this.send(contactId, callId, signal, identityKey);
      },
      hasIdentity: (contactId, identityKey) => this.sdk.hasCallIdentity(userId, contactId, identityKey),
      identityOf: (contactId) => this.sdk.callIdentity(userId, contactId),
      names: () => this.sdk.callNames(groupId),
      control: async (control) => {
        if (!main) return groupCalls.control(groupId, control);
        if (control.type === "mute") return groupCalls.control(main.groupId, { ...control, roomId: groupId });
        if (control.type === "remove") return main.remove(control.userId);
        throw new ValidationError("Do this in the main call, not in a breakout room");
      },
      joinBreakout: (from, roomId, created) => this.joinBreakout(from, roomId, created),
      ended: () => {
        if (!main) this.groupCall = undefined;
        for (const contactId of contacts) this.forget(contactId, callId);
      },
    }, introducerId, main);
    if (!main) this.groupCall = call;
    return call;
  }

  private async joinBreakout(main: GroupCall, roomId: string, created: (call: GroupCall) => void): Promise<GroupCall> {
    const { mediaServer, groupCalls } = this.groupOptions();
    const call = this.createGroupCall(roomId, main.local, groupCalls, async () => main.membersNow, undefined, main);
    created(call);
    try {
      const [access, configuration] = await Promise.all([groupCalls.joinBreakout(main.groupId, roomId), this.configuration(call)]);
      if (call.state !== "ended") await call.start(mediaServer, { ...access, isHost: main.isHost }, configuration);
    } catch (error) {
      call.finish("failed");
      throw error;
    }
    return call;
  }

  /** Call a contact. Resolves once the invite was sent, not when they answer. */
  async call(contactId: string, options: CallOptions = {}): Promise<Call> {
    if (contactId === this.userId) throw new ValidationError("You cannot call yourself");
    this.checkFree();
    const { video = false, local } = options;
    local?.claim(); // Throws if it is in use, before anything starts
    const call = this.create(generateUUID(), contactId, "outgoing", video, local);
    this.timeout(call, this.options.ringTimeout ?? RING_TIMEOUT, () => call.finish("no-answer", { action: "end" }));
    void this.findServers(call); // Already now, so that they are there when the contact accepts
    try {
      await this.send(contactId, call.id, { action: "invite", video: call.video });
    } catch (error) {
      call.finish("failed");
      throw error;
    }
    return call;
  }

  /** Tell the members that there is a call now. */
  private async announce(call: GroupCall, members: string[]): Promise<void> {
    for (const memberId of members) {
      if (memberId === this.userId) continue;
      if (call.state === "ended") return;
      call.announce(memberId);
      await new Promise((resolve) => setTimeout(resolve, ANNOUNCE_DELAY));
    }
  }

  /** A member said that there is a call. */
  private async announced(contactId: string, groupId: string): Promise<void> {
    try {
      const isMember = await this.sdk.isGroupMember(groupId, contactId);
      if (isMember && !this.closed) this.watcher?.hint(groupId);
    } catch (error) {
      logger.warn("Ignored a call of a group that could not be loaded", error);
    }
  }

  private checkFree(): void {
    if (this.closed) throw new SessionError("This CallManager is closed");
    if (typeof RTCPeerConnection === "undefined") throw new ConfigError("Calls need WebRTC, which only browsers have");
    if (this.activeCall || this.groupCall) throw new SessionError("There is already a call");
  }

  /** End all calls and stop listening, for example before the user signs out. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.sdk.onCallSignal(undefined);
    this.sdk.off(EVENTS.GROUP_UPDATED, this.groupChanged);
    this.sdk.off(EVENTS.GROUP_MEMBERS_CHANGED, this.groupChanged);
    this.groupCall?.leave();
    this.watcher?.stop();
    for (const call of [...this.calls]) {
      // Other tabs may still answer what only rings here
      if (this.isRinging(call) && this.tabs) call.finish("cancelled");
      else call.end();
    }
    for (const { timer } of this.invites.values()) clearTimeout(timer);
    this.invites.clear();
    this.tabs?.close();
    await Promise.all(this.sending.values());
  }

  private isRinging({ direction, state }: Call): boolean {
    return direction === "incoming" && state === "ringing";
  }

  private create(callId: string, contactId: string, direction: Call["direction"], video: boolean, local = new LocalMedia()): Call {
    const call: Call = new Call(callId, contactId, direction, video, local, {
      accept: (accepted) => this.accept(accepted),
      ended: (ended, tell) => this.ended(ended, tell),
    });
    this.calls.add(call);
    return call;
  }

  private find(callId: string, contactId: string): Call | undefined {
    return [...this.calls].find((call) => call.id === callId && call.contactId === contactId);
  }

  private timeout(call: Call, delay: number, action: () => void): void {
    clearTimeout(this.timers.get(call));
    this.timers.set(call, setTimeout(action, delay));
  }

  /** `isFirst` is false for a signal that another tab decrypted. That one replies to it. */
  private receive({ callId, contactId, signal }: ReceivedCallSignal, isFirst: boolean): void {
    if (this.closed || this.finished.has(callId)) return;
    if (signal.action === "group-key" || signal.action === "group-who" || signal.action === "group-people") {
      const calls = [this.groupCall, this.groupCall?.breakouts.current];
      calls.find((call) => call?.groupId === signal.groupId)?.receive(contactId, signal);
      return;
    }
    if (signal.action === "invite") {
      void this.invited(callId, contactId, signal.video, isFirst);
      return;
    }
    if (signal.action === "group-call") return void this.announced(contactId, signal.groupId);
    const invite = this.invites.get(callId);
    if (invite?.contactId === contactId) {
      if (signal.action === "ring") this.ring(invite);
      else if (signal.action === "end") this.miss(invite);
      return;
    }
    const call = this.find(callId, contactId);
    if (!call) return;
    const isCalling = call.direction === "outgoing" && ["calling", "ringing"].includes(call.state);
    switch (signal.action) {
      case "received":
        if (!isCalling) return;
        this.sendOrFail(call, { action: "ring" });
        return call.change("ringing");
      case "accept":
        if (!isCalling) return;
        void this.connect(call, true);
        return;
      case "description":
      case "candidates":
      case "restart":
        return call.receive(signal);
      case "decline":
        if (isCalling) call.finish(signal.reason);
        return;
      case "end":
        if (this.isRinging(call)) return this.missed(call, "cancelled");
        return call.finish("hung-up");
    }
  }

  private async invited(callId: string, contactId: string, video: boolean, isFirst: boolean): Promise<void> {
    if (this.invites.has(callId) || this.find(callId, contactId) || this.invites.size >= MAX_INVITES) return;
    let invite!: Invite;
    const timer = setTimeout(() => this.miss(invite), CONFIRM_TIMEOUT);
    invite = { callId, contactId, video, timer, isAllowed: false, isConfirmed: false };
    // Before waiting for anything, so that signals that come right after find it
    this.invites.set(callId, invite);
    let isAllowed = false;
    try {
      isAllowed = (await this.options.allowCall?.(contactId)) ?? true;
    } catch (error) {
      logger.error("allowCall failed, so the call is ignored", error);
    }
    if (!this.invites.has(callId)) return;
    if (!isAllowed) return this.drop(invite);
    if (this.isRefused(invite)) return;
    if (this.tabs) {
      await new Promise((resolve) => setTimeout(resolve, TAB_DELAY));
      if (!this.invites.has(callId)) return;
    }
    if (isFirst) this.reply(invite, { action: "received" });
    invite.isAllowed = true;
    if (invite.isConfirmed) this.ring(invite);
  }

  /** Whether an invite cannot ring because of the call that the user is in. */
  private isRefused(invite: Invite): boolean {
    const { activeCall } = this;
    if (!activeCall && !this.groupCall) return false;
    if (activeCall?.contactId !== invite.contactId) {
      this.reply(invite, { action: "decline", reason: "busy" });
      this.tabs?.post({ kind: "answered", callId: invite.callId, missed: true });
      this.miss(invite);
      return true;
    }
    // Both called each other. The lower ID wins, which both sides can tell without asking
    if (!activeCall.isAccepted && activeCall.id < invite.callId) {
      this.tabs?.post({ kind: "answered", callId: invite.callId, missed: false });
      this.drop(invite);
      return true;
    }
    return false;
  }

  /** The caller confirmed that they are still calling. */
  private ring(invite: Invite): void {
    invite.isConfirmed = true;
    if (!invite.isAllowed || this.isRefused(invite)) return;
    const { callId, contactId, video } = invite;
    const { activeCall } = this;
    this.drop(invite, false);
    if (activeCall && !activeCall.isAccepted) {
      // Both want this call, so nobody has to press a button
      this.remember(activeCall.id);
      this.forget(contactId, activeCall.id);
      activeCall.adopt(callId);
      this.tabs?.post({ kind: "answered", callId, missed: false });
      void this.connect(activeCall, false).then((isReady) => {
        if (isReady) this.sendOrFail(activeCall, { action: "accept" });
      });
      return;
    }
    // They would not call again if the call was still going on for them
    activeCall?.finish("hung-up", { action: "end" });
    const call = this.create(callId, contactId, "incoming", video);
    // If the caller vanished without a word
    this.timeout(call, (this.options.ringTimeout ?? RING_TIMEOUT) + CONFIRM_TIMEOUT, () => this.missed(call, "no-answer"));
    this.emit("incoming", call);
  }

  private async accept(call: Call): Promise<void> {
    if (this.activeCall || this.groupCall) throw new SessionError("End the other call first");
    this.tabs?.post({ kind: "answered", callId: call.id, missed: false });
    // First, so that it is ready when the offer comes
    if (!(await this.connect(call, false))) throw new SessionError("The call ended", { reason: call.endReason });
    try {
      await this.send(call.contactId, call.id, { action: "accept" });
    } catch (error) {
      call.finish("failed");
      throw error;
    }
  }

  /** Returns whether the call is ready to exchange descriptions. Never throws. */
  private async connect(call: Call, isCaller: boolean): Promise<boolean> {
    clearTimeout(this.timers.get(call));
    call.change("connecting");
    await this.findServers(call);
    if (call.state === "ended") return false;
    try {
      const configuration = await this.configuration(call);
      call.connect(isCaller, configuration, (signal) => {
        // The connection goes on without the chat server, and gives up by itself
        this.send(call.contactId, call.id, signal).catch(() => {});
      });
      return true;
    } catch (error) {
      logger.error("Could not start a call connection", error);
      call.finish("failed", { action: "end" });
      return false;
    }
  }

  private async configuration(call: Call | GroupCall): Promise<RTCConfiguration> {
    const iceServers = await this.findServers(call);
    const { relayOnly = false } = this.options;
    if (relayOnly && !iceServers.some(({ urls }) => [urls].flat().some((url) => /^turns?:/.test(url)))) {
      throw new ConfigError("relayOnly needs a TURN server");
    }
    return { iceServers, iceTransportPolicy: relayOnly ? "relay" : "all" };
  }

  /** Asks once per call. Without servers, a direct connection may still work. */
  private findServers(call: Call | GroupCall): Promise<RTCIceServer[]> {
    const known = this.servers.get(call);
    if (known) return known;
    const { iceServers = [] } = this.options;
    const servers = (async () => (typeof iceServers === "function" ? iceServers() : iceServers))().catch((error) => {
      logger.warn("Could not get STUN and TURN servers", error);
      return [];
    });
    this.servers.set(call, servers);
    return servers;
  }

  private answeredElsewhere(callId: string, missed: boolean): void {
    const invite = this.invites.get(callId);
    if (invite) {
      // The other tab still needs the keys for its reply, and deletes them afterwards
      this.drop(invite, false);
      if (missed) this.reportMissed(invite);
    }
    this.remember(callId);
    for (const call of [...this.calls]) {
      if (call.id !== callId || !this.isRinging(call)) continue;
      call.finish("answered-elsewhere");
      if (missed) this.reportMissed({ callId, contactId: call.contactId, video: call.video });
    }
  }

  /** `isOver` is false if the call goes on, or another tab takes care of it. */
  private drop({ callId, contactId, timer }: Invite, isOver = true): void {
    clearTimeout(timer);
    this.invites.delete(callId);
    if (!isOver) return;
    this.remember(callId);
    this.forget(contactId, callId);
  }

  private miss(invite: Invite): void {
    if (!this.invites.has(invite.callId)) return;
    this.drop(invite);
    this.reportMissed(invite);
  }

  private reportMissed({ callId, contactId, video }: MissedCall): void {
    this.emit("missed", { callId, contactId, video } satisfies MissedCall);
  }

  private missed(call: Call, reason: CallEndReason): void {
    call.finish(reason);
    this.reportMissed({ callId: call.id, contactId: call.contactId, video: call.video });
  }

  private ended(call: Call, tell: CallSignal | undefined): void {
    clearTimeout(this.timers.get(call));
    this.timers.delete(call);
    this.calls.delete(call);
    this.remember(call.id);
    // Another tab goes on with this call, so its keys are still needed
    if (call.endReason === "answered-elsewhere" || (this.closed && !tell)) return;
    if (tell?.action === "decline") this.tabs?.post({ kind: "answered", callId: call.id, missed: false });
    if (tell) this.send(call.contactId, call.id, tell).catch(() => {}); // Logged there
    this.forget(call.contactId, call.id);
  }

  private remember(callId: string): void {
    this.finished.add(callId);
    if (this.finished.size > MAX_FINISHED) this.finished.delete(this.finished.values().next().value!);
  }

  private reply({ callId, contactId }: Invite, signal: CallSignal): void {
    this.send(contactId, callId, signal).catch(() => {}); // The caller hears nothing, and gives up
  }

  private sendOrFail(call: Call, signal: CallSignal): void {
    this.send(call.contactId, call.id, signal).catch(() => call.finish("failed", { action: "end" }));
  }

  /** Delete the keys of a call, once everything about it was sent. */
  private forget(contactId: string, callId: string): void {
    this.inTurn(contactId, callId, () => this.sdk.endCallSession(this.userId, contactId, callId)).catch((error) =>
      logger.warn("Could not delete the keys of a call", error)
    );
  }

  /** Send a signal after those before it. Tries for a while, because connections drop. */
  private send(contactId: string, callId: string, signal: CallSignal, identityKey?: string): Promise<void> {
    const giveUpAt = Date.now() + SEND_TIMEOUT;
    return this.inTurn(contactId, callId, async () => {
      for (;;) {
        try {
          return await this.sdk.sendCallSignal(this.userId, contactId, callId, signal, identityKey);
        } catch (error) {
          // Not `instanceof`, because an app can load the main package as another module format
          const canRetry = (error as Partial<SDKError> | undefined)?.retryable === true && Date.now() < giveUpAt;
          // The user is told at once that they cannot call, and nobody waits for a sign-out
          if (!canRetry || signal.action === "invite" || this.closed) {
            logger.warn("Could not send a call signal", error);
            throw error;
          }
        }
        await new Promise((resolve) => setTimeout(resolve, SEND_RETRY_DELAY));
      }
    });
  }

  private inTurn(contactId: string, callId: string, task: () => Promise<void>): Promise<void> {
    const turn = JSON.stringify([contactId, callId]);
    const result = (this.sending.get(turn) ?? Promise.resolve()).then(task);
    const settled = result.catch(() => {}).then(() => {
      if (this.sending.get(turn) === settled) this.sending.delete(turn);
    });
    this.sending.set(turn, settled);
    return result;
  }
}
