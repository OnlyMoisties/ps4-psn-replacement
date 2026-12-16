# party daemon push events (sessionManager v2)

went through this by hand with capstone, 2026-12-16.
main file is the 14.02 party eboot (NPXS21002). addresses are text vaddrs (file offset - 0x4000).
checked against the 10.xx eboot too, see section 6.

---------------------------------------------------------------------------------------------------
## 1. Registration and filters

There are two independent push consumers in the daemon.

### 1a. Party session client (np_session_client_party2_session): the main v2 party path
* Listener object: 0x70 bytes, vtable `0x6bdc30`, created at 0x16e16f. Its vtable entries are:
  * +0x38 `0x191910`: the main dispatcher (push-context events)
  * +0x40 `0x191780`: customMessage:noSeq handler (normal events)
  * +0x48/+0x50 and +0x58/+0x60: the two filter tables (see below)
  * +0x68 `0x172d10` returns NULL, so no extdData key is used
* Setup is done in `0x186170`, which uses the WebApi2 wrapper vtable `0x6c0778`. The relevant slots are +0xb0 CreateFilter, +0xb8 IntCreateCtxIndFilter, +0xc8 RegisterCallback and +0xd8 RegisterPushContextCallback.
  * **Filter A** is built by `0x188d00`. It is `sceNpWebApi2PushEventCreateFilter(libCtx, handleId, "sessionManager", npServiceLabel, params, 1)`.
    * If the label is -1, it calls `IntPushEventCreateCtxIndFilter(libCtx, handle, params, n)` instead.
    * The table at `0x6eb3a8` holds one data type: `psn:sessionManager:sys:v2:ps:customMessage:noSeq:created`.
    * It is registered with **RegisterCallback(userCtx, filterId, cb=0x188e90, arg=listener)**.
  * **Filter B** is built the same way.
    * Its table at `0x6eb3b0` holds 24 data types: `psn:sessionManager:sys:v2:` + partySession:created, partySession:deleted, ps:members:created/updated/deleted, ps:customMessage:created, ps:maxMembers:updated, ps:sessionName:updated, ps:joinableUserType:updated, ps:visibilityType:updated, ps:customData1..4:updated, ps:owner:updated, ps:m:voiceChatActivated:updated, ps:m:isOnShareScreen:updated, ps:m:customData1..4:updated, ps:bridges:created, ps:bridges:deleted, ps:m:blockList:updated.
    * It is registered with **RegisterPushContextCallback(userCtx, filterId, cb=0x188f50, arg=listener)**.
* FilterParameter layout (0x58 bytes, from `0x188d00` and `0x2d9406`):
  * `char dataType[0x40..0x41]` at +0
  * `const ExtdDataKey* pExtdDataKey` at +0x48 (key = `char[0x21]`)
  * `size_t extdDataKeyNum` at +0x50

### 1b. "Miranda" PushEventListener (joinable-session list / invitations), 0x2d6xxx..0x2dbxxx
* It uses a second WebApi2 wrapper, vtable `0x6bb120` (+0xa0 CreateFilter, +0xb0 RegisterCallback).
* CreateFilter is called at 0x2d94aa with **npServiceName = NULL and label = 0**. The params come from the record table at `0x6ccb00` (13 records of 0x28 bytes: `{kind, dataType, extdDataKey, featureMask, handler}`):
  * `np:service:blocklist`
  * `np:service:presence2:system:gameTitleInfo`
  * `np:service:gamingLoungeGroups`, with extdDataKey `"data"`
  * `psn:sessionManager:sys:outside:v2:partySession:deleted`
  * `...outside:v2:ps:members:deleted|created|updated`
  * `...outside:v2:ps:m:isOnShareScreen|appearOffline|blockList:updated`
  * `...outside:v2:ps:joinableUserType|visibilityType:updated`
  * **`psn:sessionManager:sys:v2:ps:invitations:created`**
* It registers a normal callback: RegisterCallback with cb = `0x2d96c0`, which packs the arguments and calls `0x2d72e0` (the `onPushEvent` logger).

---------------------------------------------------------------------------------------------------
## 2. Callback signatures

The 14 normal-callback arguments are proven by the log string at 0x55e608 ("onPushEvent(userContextId, callbackId, npServiceName, npServiceLabel, toAddress, toOnlineId, fromAddress, fromOnlineId, dataType, data, dataLength, extdData, extdDataCount)") and by the register use in 0x188e90 and 0x2d96c0.

```c
typedef struct { uint64_t accountId; int32_t platform; int32_t pad; } SceNpPeerAddressA;   // [+0] u64, [+8] int
typedef struct { char val[64+1]; } SceNpWebApi2PushEventDataType;                         // strncmp'd directly
typedef struct { char key[33]; /*pad to 0x28*/ const char *pData; size_t dataLen; } SceNpWebApi2PushEventExtdData; // 0x38 bytes (0x2d7e85: data @+0x28, len @+0x30)
typedef struct { char id[37]; } SceNpWebApi2PushEventPushContextId;                      // UUID string, strncmp len 0x25 (0x16f44f)

// RegisterCallback cb   (daemon: 0x188e90, miranda: 0x2d96c0)
void cb(int32_t userCtxId,             // edi
        int32_t callbackId,            // esi
        const char *npServiceName,     // rdx
        SceNpServiceLabel label,       // ecx
        const SceNpPeerAddressA *pTo,  // r8   REQUIRED non-NULL (0x188ea8)
        const SceNpOnlineId *pToOnlineId,   // r9   unused by party code
        const SceNpPeerAddressA *pFrom,     // [rsp+8]  optional (NULL -> zeros)
        const SceNpOnlineId *pFromOnlineId, // [rsp+10] unused
        const SceNpWebApi2PushEventDataType *pDataType, // [rsp+18] REQUIRED
        const char *pData,             // [rsp+20] REQUIRED (JSON, not necessarily NUL-terminated; len used)
        size_t dataLen,                // [rsp+28]
        const SceNpWebApi2PushEventExtdData *pExtdData, // [rsp+30] ignored by party path
        size_t extdDataNum,            // [rsp+38] ignored by party path
        void *pUserArg);               // [rsp+40] REQUIRED (listener)

// RegisterPushContextCallback cb   (daemon: 0x188f50) -- 16 args
void pcb(int32_t userCtxId,            // edi
         int32_t callbackId,           // esi
         const SceNpWebApi2PushEventPushContextId *pPushCtxId, // rdx (strncmp 37 vs session's ctx id)
         int32_t ctxCbType,            // ecx: ==1 -> daemon ignores data and calls listener vt+0x28(pushCtxId)
                                       //      (0x172ab0: session resync/teardown). Anything else = normal event. [not sure what this is, send 0]
         const char *npServiceName,    // r8   (unused; position inferred)
         SceNpServiceLabel label,      // r9   (unused; position inferred)
         const SceNpPeerAddressA *pTo, // [rsp+8]  REQUIRED
         const SceNpOnlineId *pToOnlineId,   // [rsp+10]
         const SceNpPeerAddressA *pFrom,     // [rsp+18] optional
         const SceNpOnlineId *pFromOnlineId, // [rsp+20]
         const SceNpWebApi2PushEventDataType *pDataType, // [rsp+28] REQUIRED
         const char *pData,            // [rsp+30] REQUIRED
         size_t dataLen,               // [rsp+38]
         const SceNpWebApi2PushEventExtdData *pExtdData, // [rsp+40] ignored
         size_t extdDataNum,           // [rsp+48] ignored
         void *pUserArg);              // [rsp+50]
```
* The normal callback forwards to `listener->vt[0x40](&to, &from, dataType, data, len)`, which is `0x191780`.
* The push-context callback forwards to `listener->vt[0x38](&to, &from, pushCtxId, dataType, data, len)`, which is `0x191910`.

---------------------------------------------------------------------------------------------------
## 3. Context the dispatcher needs (beyond data type + JSON)

* **The session id comes from the JSON** (root key `"sessionId"`). ExtdData is never read: filters carry no extd keys, and the callbacks ignore args 12/13. If `sessionId` is missing, or is not a string under 128 chars, the dispatcher aborts for **every** type (0x1919cf / 0x191839).
* **The push context id is mandatory for all filter-B events.**
  * Handlers look the session up with `0x16f370(sessionId, pushCtxId)`, which strncmps the 37-char context id against the session object (+0x14) and also requires a sessionId match.
  * The context is created locally (`sceNpWebApi2PushEventCreatePushContext`).
  * It is sent to the server in the create/join body (`"pushContexts":[{"pushContextId":"<uuid>"}]`, built at 0x18a168).
  * It is also sent with `PUT/POST %s/%s/member/me/pushContexts` and body `{"pushContexts": [{"pushContextId": "%s"}]}` (0x194af9).
  * The replacement server must deliver each v2 event **as a push-context event carrying that member's pushContextId**. An event without it, or with a different id, is dropped. How the id travels on the wire is decided inside libSceNpWebApi2/Push2, not in this daemon.
* `pTo` is used only to drop members:created for yourself and to detect "I was removed" on members:deleted. `pFrom` is not used by the v2 dispatcher.
* `customMessage:noSeq` arrives on the normal callback, so it has no push context (rdx=0 is passed to the handler).

---------------------------------------------------------------------------------------------------
## 4. JSON formats (v2 dispatcher 0x191910, SAX parser vtable 0x6c0548 handler 0x1acb90)

Parsing uses `sceNpJsonParseEx` SAX events. Event codes: 1 obj-start, 2 obj-end, 3 arr-start, 4 arr-end, 5 key, 6 value. Value types: 1 true, 2 false, 3 number (token text), 4 string.
Root keys are matched at depth 1, so **they must sit in the top-level object**.

Root keys (0x1accf8..0x1ace82):

| key | type | stored | limit |
|---|---|---|---|
| sessionId | string | +0x4a8 | <128 |
| members | array of member objects | list +0x540, last also in slot +0x560 | |
| owner | object (member keys) | slot +0x560 | |
| maxMembers | **number** (strings ignored) | +0x26b8 u32 | |
| customData1..4 | string | +0x26c0..0x26d8 (heap) | <=0x800 |
| sessionName | string | +0x26e0 (heap) | <=0x301 |
| joinableUserType | string `FRIENDS`/`INVITE_ONLY` | +0x26e8 | |
| visibilityType | string `FRIENDS_ONLY`/`INVITE_ONLY` | +0x26ec | |
| customProperties | object (see below) | | |
| customMessage | object `{channel, payload}` | | |
| bridges | array of bridge objects | +0x230.. | |

**Member object.** Keys are handled by 0x197520, falling back to 0x196930:
* `accountId`: **decimal string** (sceNpStrToUInt64). A JSON number is ignored.
* `platform`: string. One of `PS4|PS3|PS VITA|PROSPERO|PS5|MOBILE_APP|REMOTE_PLAY|PSPC`.
* `onlineId`: string, up to 16 chars.
* `joinTimestamp`: string or number (u64).
* `deviceUniqueId`: string, under 129 chars.
* `joinOrder`: **number** (int32).
* `voiceChatActivated`, `customFlag1`, `isOnShareScreen`: bool.
* `customData1..4`: string, under 2048 chars.
* `customProperties`: object containing:
  * `leftEventCause`: string, `MEMBER_LEFT` (0) or `KICKED_OUT` (2). Any other value gives 3.
  * `deletedEventCause`: string (accepted, ignored).
  * `joinTimestamp`: number only.
  * `from`: object with the member keys accountId, platform and onlineId.

**Bridge object** (0x196d80): `bridgeId` (string, under 65 chars), `bridgeToken` (string, under 65), `bridgeEtag` (string, under 33).

**customMessage** (0x197000): `channel` (string, under 65), `payload` (string, at most 0x4000).

Per event:
* `partySession:created`: only sessionId is parsed, then **ignored** (0x1919eb).
* `partySession:deleted`: `{"sessionId"}`. Calls listener vt+0x78(sess, ctx, cause=0).
* `ps:members:created`: `{"sessionId","members":[{member}]}`. Uses the **last** member in the array. It is skipped if member.accountId+platform equals `pTo`. Calls vt+0x98.
* `ps:members:updated`: same shape as created. Calls vt+0xa0(last member).
* `ps:members:deleted`: `{"sessionId","members":[{accountId,platform,onlineId,..., "customProperties":{"leftEventCause":"MEMBER_LEFT"|"KICKED_OUT"}}]}`. Loops over every member:
  * If the member is me: vt+0x78(sess, ctx, leftEventCause).
  * Otherwise: vt+0x80(member).
* `ps:owner:updated`: `{"sessionId","owner":{"accountId","platform","onlineId"}}`. Calls vt+0x90 with code 0x15.
* Session attribute events all call vt+0x90(code, &value):
  * `ps:maxMembers:updated`: `{"sessionId","maxMembers":N}`, code 0xe.
  * `ps:sessionName:updated`: code 5.
  * `ps:customData1..4:updated`: codes 9..0xc.
  * `ps:joinableUserType:updated`: code 0x10.
  * `ps:visibilityType:updated`: code 0x11.
* Member update events take `{"sessionId","members":[{accountId,platform,<field>}]}` and call vt+0xa8(peer of the last member, code, &value):
  * `ps:m:voiceChatActivated:updated`: code 4.
  * `ps:m:isOnShareScreen:updated`: code 0x14.
  * `ps:m:customData1..4:updated`: codes 9..0xc.
* `ps:bridges:created`: `{"sessionId","bridges":[{"bridgeId","bridgeToken","bridgeEtag"}]}`. Calls vt+0xb0(id, token, etag).
* `ps:bridges:deleted`: `{"sessionId"}`. Calls vt+0x10.
* `ps:customMessage:created`: `{"sessionId","customMessage":{"channel","payload"},"customProperties":{"from":{accountId,platform,onlineId}}}`. Calls vt+0x18 with the hasSeq flag set to 1. "from" is read only from **root customProperties**.
* `ps:customMessage:noSeq:created` (normal callback, 0x191780): same body as customMessage:created. Calls vt+0x18 with ctx=0 and flag=0.
* `ps:m:blockList:updated`: `{"sessionId", "customProperties":{"from":{...}}}`. Calls vt+0xb8(&from). The meaning is **uncertain**.

**Miranda layer** (section 1b): it parses with miranda::json.
* Generic handler `0x2d8220` is used for invitations:created, outside partySession:deleted and outside members:created/updated. It requires only root `"sessionId"` (string). The result feeds `JoinableSessionListManager::OnEvent(V2PartySessionPushEvent)`, which logs dataType and sessionId.
* Outside `members:deleted` (`0x2d84b0`) requires `sessionId` plus `members[]`. Each member must have all of: accountId, onlineId, platform and deviceUniqueId (strings), and joinOrder (number).

**Older np:service party layer** (dispatcher 0x1a2b70/0x1a2e00, parser vtable 0x6c05f8):
* Data types: `np:service:sessionManager:partySession:{updated, member:joined, member:left, bridge:updated, bridge:deleted, binaryMessage:received, owner:updated, noSeq:binaryMsg:received}`.
* Keys: sessionId, bridge{bridgeId,bridgeToken}, partyOwner, channel, payload, joinTimestamp, customData1, leftEventCause, plus for `updated`: customData1, customData2 and maxMembers.
* Nesting was not fully traced. This layer is probably for SDK/game party sessions rather than the v2 system party.

---------------------------------------------------------------------------------------------------
## 5. Uncertain / not traced
* What arg4 (ecx) of the push-context callback means, and the exact positions of npServiceName/label in r8/r9.
* Which npServiceLabel filter A/B use. It comes from runtime state (+0x34 of the push object), and -1 switches to the CtxInd filter.
* blockList:updated semantics, and how the np:service layer's filters get registered.

## 6. FW 10.xx check
The structure is the same.
* The dispatcher at 0x18ad45.. has the same 24+1 strncmp list, in the same order.
* Root keys (0x1a5708..0x1a587f) are identical.
* Member keys (0x18fa10 accountId/platform/onlineId/customProperties/joinTimestamp/deviceUniqueId/joinOrder; 0x190602 voiceChatActivated/customData1-4/isOnShareScreen/joinOrder/customFlag1) are identical.
* customProperties keys (0x18fca0 leftEventCause/joinTimestamp/deletedEventCause/from), bridge keys (0x18fe4a) and customMessage keys (0x1900c1 channel/payload) are identical.
* `{"pushContexts": [{"pushContextId": "%s"}]}` is present (0x18dbfb), and so is `ps:invitations:created`.

## 7. how im delivering them

10.xx/14.02 register these callbacks while the daemon starts up, before my module is loaded, so hooking the register calls gets nothing. so i go straight to the listener instead:

- dispatcher = function with the v2 type strings (partySession:created ... ps:m:blockList:updated). 14.02 0x191910, 10.xx 0x18ac80
- vtable = wherever the image data points at the dispatcher, minus 0x38. 10.xx has a second (base class) vtable with ud2s in it, take the one where +0x40 is a real function
- listener objects = heap qwords equal to that vtable
- live check: L[0x68] = owner, L[1] == owner[1], and the owner points back at L (owner+0x310 on 14.02, +0x720 on 10.xx). a dead copy fails this - calling one of those killed the daemon on 10.xx
- then do exactly what the push context callback does: vt[0x30](L) then vt[0x38](L, &to, &from, pushCtxId, dataType, data, len). normal (noSeq) events go to vt[0x40](L, &to, &from, dataType, data, len)
- to/from = {u64 accountId, int platform (3), int 0}

server side: every event is queued per user with that users pushContextId, the home screen relay polls psnr/pushPoll every ~2s and drops each one into /data/GoldHEN/psnr/push/ for the daemon.
