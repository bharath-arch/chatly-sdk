# Security review of calls

Date: 29 December 2026. Covers `chatly-sdk/calls`, `chatly-sdk/calls/livekit`, `chatly-sdk/calls/effects`, and the parts of `chatly-sdk/server` for calls, before their first release.

**This is a review by the authors, done with the help of an AI, and not an independent audit.** Calls stay experimental, and they are part of the external review in [#22](https://github.com/bharath-arch/chatly-sdk/issues/22).

## What was looked at

The source was read against the goals in [SECURITY.md](../SECURITY.md#calls-experimental), with these attackers in mind:

- a dishonest chat server
- a dishonest media server
- a member or guest with changed software
- someone who only has a link

| Area | Questions |
|---|---|
| Signalling | Who can send which signal, and is it checked before use? Can a signal be replayed, or be used in another call? |
| Media keys | Who gets a key, when is it replaced, and can the server choose who? Does unencrypted media ever get in or out? |
| Tokens | What does a token allow, for how long, and for whom? |
| Links and guests | What does a link give away? Who decides who a guest is? |
| Host controls | Is everything checked by the server? Can anyone turn on someone's microphone? |
| Breakout rooms | Does anything from one room get into another, or into the main call? |

## Findings that were fixed

None of these was in a released version.

| Severity | Finding | Fix |
|---|---|---|
| Medium | Someone who went to a breakout room while the browser still asked them which screen to share, shared it with the main call | A screen that was chosen after leaving a call is not sent. Recordings and captions cannot be started in the main call from a room either |
| Medium | In Firefox, leaving a breakout room ended the worker that blocks unencrypted media in the main call. New media stayed silent there. Nothing got through unencrypted | Every connection has its own |
| Not a security problem | In Firefox, sound sometimes did not come back after a breakout room | Lines for sound are muted instead of closed |
| Low | Someone who was hard to reach for 15 seconds was never told that a recording runs | It is said again for the whole call |
| Low | A dishonest server could give a breakout room the ID of the main call. Devices would then have taken the key of one for the other | Room IDs that are in use already are ignored |
| Low | A dishonest server could keep every device busy with a countdown that ends far in the future | Timers have a limit |
| Low | A name that a member passes on about a guest could contain characters that turn around or hide the text after it | They are removed |
| Low | People who are not in the call could make a device keep any number of keys for them | At most 1000 people |

## Checked, and in order

- Signals go through Olm sessions of their own, and are parsed before use. Unknown ones are ignored.
- Everyone's key in a group call comes from `crypto.getRandomValues()`, is new after anyone comes or goes, and goes only to members of the group and to guests whom a member introduced with their identity key.
- LiveKit's own ways to derive keys and to stop using a key after errors are off, so injected media cannot silence someone for good.
- Media that is not encrypted is neither sent nor played, also in the moment before LiveKit connects the encryption.
- Tokens of the media server are for one user and one room, last 60 seconds, and allow no administration. Its secret never leaves the server.
- Links are random numbers of 192 bits, expire, and can be revoked. Wrong ones get the same answer as expired ones.
- Every action of a host is checked by the server when it happens. The SDK refuses when a server asks it to turn on a microphone or camera.
- Requests about calls and TURN passwords are limited per user.

## Known limits

They follow from the design, and are described in [SECURITY.md](../SECURITY.md#calls-experimental). The most important ones:

- Participants know each other's keys. One who works together with the media server can send something in another's name.
- The media server can hold things back, also the notice that someone records.
- Who is a host, and who belongs in which breakout room, is said by the server.
- The names of guests are not verified. Compare safety numbers.

## Not covered

- The code of LiveKit, MediaPipe, browsers and `nnnoiseless`, apart from how Chatly uses it
- Attacks on the network with real servers, and load tests
- Safari and phones
