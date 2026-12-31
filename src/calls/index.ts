/**
 * Audio and video calls with screen sharing, in browsers. Experimental, and not independently
 * audited. Start with {@link CallManager}, and read the
 * [guide](https://github.com/bharath-arch/chatly-sdk/blob/main/docs/calls.md).
 *
 * @module chatly-sdk/calls
 */
export { CallManager } from "./callManager.js";
export type { CallManagerOptions, CallOptions, LinkOptions, MissedCall } from "./callManager.js";
export { Call } from "./call.js";
export type { CallEndReason, CallState } from "./call.js";
export type { MediaSource, MediaState, RemoteStreams } from "./connection.js";
export { GroupCall } from "./groupCall.js";
export type { GroupCallEndReason, GroupCallParticipant, GroupCallState, Pin, Reaction, WaitingGuest } from "./groupCall.js";
export type { GroupCallInfo } from "./groupCallWatcher.js";
export { LocalMedia } from "./localMedia.js";
export type { DeviceOptions, LocalSource } from "./localMedia.js";
export type { TrackProcessor } from "./trackProcessor.js";
export { listDevices, MediaError, onDevicesChanged } from "./media.js";
export type { Devices, MediaErrorReason } from "./media.js";
export { KEY_SLOTS } from "./mediaServer.js";
export type {
  ConnectionQuality,
  JoinRoomOptions,
  MediaRoom,
  MediaRoomHandlers,
  MediaServer,
  RemoteMedia,
  RoomAccess,
  RoomEndReason,
  VideoQuality,
  VideoSource,
} from "./mediaServer.js";
export { BrowserCaptions } from "./browserCaptions.js";
export type { CaptionsAvailability } from "./browserCaptions.js";
export { Breakouts } from "./breakouts.js";
export type { Announcement, BreakoutRoom } from "./breakouts.js";
export { Captions } from "./captions.js";
export type { Caption, Captioner } from "./captions.js";
export { Polls } from "./polls.js";
export type { NewPoll, Poll } from "./polls.js";
export { Questions } from "./questions.js";
export type { Question } from "./questions.js";
export { Recording } from "./recording.js";
export type { RecordingEnd, RecordingOptions } from "./recording.js";
export { RecordingFile } from "./recordingFile.js";
export type { RecordingTarget } from "./recordingFile.js";
export { canShareScreen, ScreenShare } from "./screenShare.js";
export type { ScreenShareOptions } from "./screenShare.js";
