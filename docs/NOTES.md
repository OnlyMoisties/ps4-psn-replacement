# notes

everything ive found doing this, roughly in order. addresses are 14.02 unless it says otherwise (eboot text vaddr = file offset - 0x4000).

## getting at sonys files

- goldhen ftp RETR on /system/common/lib/*.dll.sprx and /system_ex/app/NPXS20001/psm/Application/*.sprx gives decrypted elfs with the .net PE inside. cut the PE out and `ilspycmd -p` it. method bodies are empty (aot) but every name and type is there
- friends and party screens are react native apps - /system_ex/rnps/apps NPXS24000 (friends), NPXS24005 (party). bundles are encrypted on disk (RNPSHEDR) but decrypted in memory, jsdump pulls them
- data path = RN native modules (FriendsModule, AccountModule, PartyModule) -> Sce.Vsh.Np.WebApi/WebApi2 -> native `_sceNpWebApi*`. sign in from `_sceNpManagerIntGetSigninState`, GetAccountId, GetOnlineId
- heads up, goldhen ftp decrypts prx files when you download them, so a downloaded prx never matches what you uploaded

## sign in

- fakes in the home screen probe, only for the linked user and only when the real call fails:
  - GetSigninState, AccountId, OnlineIdSdk/Internal, NpIdSdk, parental (age 30)
  - GetVshAccessToken = the users psnr token (placeholder till the portal sends it)
- never call the real PfAuth - sonys server answers 0x80de0051 (firmware too old) and you get "update the system software". UpdateVshAccessToken never called either
- never-psn users (like a fresh 9.00 account) also need: GetAccountCountryA 'gb', DateOfBirthA, GetLastAccountLanguage 'en-GB', GetAccountType 5, GetAccountNpEnv 'np', IsSubAccount no. without them the RN AccountModule rejects -> NP-34998-3
- WebApi2.CreateUserContext fails 0x80559b0c for those users so they get our own context ids (0x7EE00000+n), requests on them never go near sonys lib
- the home screen redraws when you call Sce.Vsh.Lx.UT.Np.Utility.OnNotifyState(user, 2, SceNpId) - **has to be on the ui thread** (from a worker it throws "Not calling on main thread"). i run it from a LiveAreaScene.OnUpdate hook 12s after load, then ProfileCacheManager.RefreshCache(user)
- any dashboard reset (SIGKILL or exit) = CE-36329-3 so the keeper loads into the running dashboard, never resets it

## friends

gate chain to get sonys friends app working:
- npmanager fakes above
- c# hooks: FriendPlugin.get_RichProfileEnabled = 0, FriendPlugin.CheckSigninState = 1, **Sce.Vsh.Friend.Util.IsSignedIn = 1** (friend libs own check before every request)
- CreateContext(onlineId) falls back to CreateContextA(user)
- id mapper hooks (AccountIdToOnlineId etc) answered from the #IDS list
- web api v1 + v2 answered from the server rules, anything unanswered blocked locally (0x80550006)

shapes that work:
- `userProfile/v2/internal/users/<me>/friends` -> {"friends":[NUMBER ids], totalItemCount, ...}. quoted ids fail
- `userProfile/v1/users/profiles2?onlineIds=` -> exactly the ids asked for, **in that order**. returning everyone broke friend requests ("cannot load") - thats why its a live read now
- `basicPresences?type=primary&accountIds=` -> availability, primaryPlatformInfo{onlineStatus,platform,lastOnlineDate}, gameTitleInfoList
- 9.00 asks the v1 internal paths, same shapes
- the RN friends app fetches sony hosts directly (NetworkingModule.sendRequest), psnweb rewrites them to /npapi
- playersMet with an empty players list breaks friend requests, left out
- never mtrace NetworkingModule '*', froze the shell

## web profile

- profile from friends opens sonys web app "friday". hosted on my server with every sony host rewritten to /npapi, getBaseUrl patched to /npapi/np-ps4
- memscan swaps the urlconfig url in memory for mine, same length so the string objects dont break
- 9.00 with sony dns blocked cant get urlconfig at all (CE-38703-1) so h_wvload sets the app url straight to ours
- dont send displayableOldOnlineId, it shows "Previously: X"

## party daemon

- NPXS21002 ScePartyDaemon, own process. goldhen can load a prx into it the same way
- 14.02 uses a **static "miranda" np stack** built into the eboot, not libSceNpManager, so normal hooks never see it. 10.xx and 9.00 import from libSceNpManager like normal
- daemon cant do https at all (every libSceHttp https call = 0x8095f00c, Http2Init = 0x817b121c), plain http fine. so the home screen probe relays for it:
  - daemon writes `/data/GoldHEN/psnr/fwd/req_<pid>_<n>.txt` = "METHOD\nPATH\nACCT=<id>\n" + body
  - home screen POSTs it to /api/forward, writes res_*.txt = "status\nbody"
  - home screen also keeps the daemons answers file updated
- daemon debug print (call after the "SessionCache::Init() localDuid=%s" string) - hook it and the daemon explains itself in the log. also where i grab the localDuid

### auto scan (no fixed offsets)

| thing | how its found |
|---|---|
| debugLog | call right after the "SessionCache::Init() localDuid=%s" lea |
| signedInLookup | func start of "Specified user[%d] has not signed in to PSN yet.\n" |
| getState + onSignedIn | last two calls before the "sceMirandaNpGetState() failed" xref |
| loginHandler | func start of that same xref |
| eventLoop | caller of loginHandler that stores xmm0 (frame time) in its first 0x20 bytes |
| miranda wrappers | near getState, told apart by vtable slot 0x28 acct / 0x30 oid / 0x38 country / 0x40 uidByAcct / 0x60 state |
| push listener | see party_push_events.md |

found offsets:

| fw | debugLog | lookup | getState | onSignedIn | loginHandler | eventLoop |
|---|---|---|---|---|---|---|
| 14.02 | 0xcc0 | 0x171a0 | 0x104470 | 0x17da0 | 0x17700 | 0x16e30 |
| 10.xx | 0xef0 | 0x18940 | import | 0x19520 | 0x18ea0 | 0x18430 |
| 9.00 | 0xb50 | 0x118f0 | import | 0x123b0 | 0x11e20 | 0x113a0 |

- psn tells the daemon "signed in" at boot before we load, so i hook the per frame event loop and run its own sign in once for the linked user. then POST psnr/partyReset so the server drops you from old parties (psn does the same when a console disappears)
- miranda GetUserIdByAccountId (0x1043b0) has to map our account id back to the linked user or MakeRoomPartySessionMemberData fails 0x80550006
- the session lib grabs your identity at boot sign in - change the account id and you have to restart the daemon (partykill + reinject)

### party json (keys straight from the daemon parsers)

v2 (10.xx / 14.02):
- GET users/me/partySessions -> {"v2UserPartySessions":[{sessionId, member}]}
- GET friends/partySessions -> {"v2PartySessions":[FriendJoinedParty2Session]} = session + memberJoinableStatus "JOINABLE" + friends[]
- GET users/me/partySessionsInvitations -> {"invitations":[]}
- GET partySessions?view=v3 -> {"v2PartySessions":[session]} where session = sessionId sessionType groupId createdTimestamp maxMembers sessionName members[] owner{} bridges[{bridgeId,bridgeToken,bridgeEtag}] joinableUserType visibilityType partyJoinable partyRequestToJoinable
- member = accountId (string) platform onlineId customProperties joinTimestamp deviceUniqueId joinOrder
- deviceUniqueId has to be the consoles real localDuid, empty = 0x80553719
- one party per user, an old one first in the list = 0x80553727
- join POST .../members replies {"members":[added members]}, not the session
- timestamps = unix ms as a string
- closed (INVITE_ONLY) parties stay hidden unless youre invited, group parties show as FRIENDS / FRIENDS_ONLY

v1 (9.00):
- parties live inside gaming lounge groups. groups/search -> one fixed group id per sorted member set
- sonys party screen asks with a double slash (groups//<id>) so answer both
- create reply = a FLAT session, no bridges (bridges in the create reply crashed the daemon), no extra nested member keys (crashed too)
- v1-all read = {"partySessions":[session with bridges]}
- PATCH members/me -> 204
- share play needs subscriptions/v2/users/me/premium {"authorization":true} or NP-32182-6

platform numbers: 1 ps3, 2 vita, 3 ps4, 5 ps5, 8 pc

### errors ive hit

| code | meaning |
|---|---|
| 0x80550006 | signed out / request blocked |
| 0x80553404 | push registration on a fake context |
| 0x80553719 | string too long (>0x800) or a member/duid didnt match |
| 0x80553726 | member not found in list |
| 0x80553727 | old party returned first |
| 0x8095f00c | https in the party daemon |
| NP-31730-4 | 9.00 parties screen, gaming lounge groups not answered |
| CE-41502-2 / NP-43339-2 | group ids / double slash rules |

## party generations

- 5.05 = NP Matching2 rooms + RUDP p2p voice + /v1/sessions invites. no miranda / sessionManager / webrtc. module skips it safely
- 9.00 = sessionManager v1 + gamingLoungeGroups + webrtc
- 10.xx and up = sessionManager v2 (v2PartySessions) + webrtc

going with 10.xx -> latest

## keeper / loading

- keeper sits in shellcore, watches for new shelluis, copies the modules into the shellui sandbox (/mnt/sandbox/NPXS20001_xxx/Temp/psnr/) and loads them
- dashboard wipes its Temp ~11s after start, the probe heartbeat (hb.txt) tells that apart from a real restart
- 5.05 has no Temp in the sandbox, system_tmp is tiny, loading from /user/data/GoldHEN/ works
- the probe waits for all 6 psn libs at dashboard start (0x80020002 till theyre up). OrbisKernelModule is unsigned, cast before < 0
- hot reload registry: UD/GoldHEN/psnr/hookreg_<kind>_<pid>.txt = "<eboot base> <reg addr>". newer copy re-points the hooks and calls sonys original, old threads stop on a generation counter
- dont hammer the goldhen :9090 loader with polling, it dies

## stuff left

- push into the v2 daemon (in progress)
- voice - webrtc_daemon.self + RtcChannelManager, stun from UriBuilder::GetStunServerUri
- 10.xx avatars
- keeper reload after a shell crash
- block *.update.playstation.net in the probe too
- messages, music panel -> radio
