# ps4 psn replacement

my psn replacement for the ps4. sonys own ui (friends, profile, parties, messages etc) stays exactly how it is, i just swap whats underneath so it all runs off psnr instead of psn. console never talks to sony.

## what works so far

- signed in to psn on the home screen with your psnr name, avatar and trophies on the top bar
- friends app shows your real psnr friends, online status, now playing, last online
- friend requests - accept, decline, send, cancel, remove all go through to psnr
- sonys web profile (the "friday" app) fully loads off my server - overview, games, friends, trophies panel
- parties
  - create on 9.00, 10.xx and 14.02
  - invite + join between two consoles (14.02 -> 10.xx tested)
  - leave = only you leave, party ends when its empty
  - parties you can join list (friends open parties + group parties)
- one account id per psnr user on every console (no more two consoles reporting the same psn id)
- hot reload - drop a new copy of a module in and it takes over the hooks live, no reboot
- auto scan - all the party daemon stuff gets found from sonys own log strings so it isnt tied to one firmware

## whats being worked on

- push events so the host sees people join live (member joined/left, invites). server + relay side done, delivering into the 10.xx/14.02 daemon now
- party voice (webrtc, needs the bridge / customMessage signalling relayed)
- elapsed time on the joiners side shows aN:aN
- 10.xx avatars
- keeper reloading the layer after a shell restart
- messages, music -> radio, notifications after that

## firmwares

| fw | party type | status |
|---|---|---|
| 5.05 | matching2 rooms + rudp p2p voice | not doing it, module skips safely |
| 9.00 | sessionManager v1 + gaming lounge groups | works but not the target |
| 10.xx - 14.02 | sessionManager v2 + webrtc | **the target** |

`tools/party_gen_check.py <console ip | eboot.bin>` tells you which one a firmware is.

## layout

```
console/
  src/probe.c       the main one. built in different modes for each process:
                      psnprobe.prx   SceShellUI (home screen) - sign in, web api answers, relay to the server
                      psnweb.prx     SceShellUI c# hooks (MONO_MODE) - web views, friends gates, signed in notice
                      psndaemon.prx  ScePartyDaemon (DAEMON_MODE) - party sign in, auto scan, push delivery
  src/keeper.c      sits in SceShellCore, loads the layer into every new SceShellUI
  src/restart.c     clean shellui / party daemon restart (exit(0))
  src/lxdump.c      mono reflection dump (research)
  src/jsdump.c      dumps the react native bundles from memory (research)
  src/memscan.c     same length url swap in memory (profile / whats new)
  payload/start.c   tiny goldhen :9090 payloads that load a prx into a process
  build.ps1         builds everything into dist\
tools/
  party_gen_check.py
docs/
  NOTES.md                 everything ive found, how each bit works
  party_push_events.md     how push events get into the party daemon
```

## how it runs

1. jailbreak (goldhen)
2. `start_keeper.bin` to :9090 - keeper goes into shellcore and loads psnprobe + psnweb into the dashboard
3. `start_partyprobeN.bin` - loads psndaemon into the party daemon
4. the home screen probe does all the https (party daemon cant), it passes requests through files in `/data/GoldHEN/psnr/fwd/`

later on the helper payload will do all of this in one payload.

## building

needs the openorbis toolchain + goldhen sdk (paths at the top of build.ps1).

```
powershell -File console\build.ps1
```

every hot reload needs a new file name (psndaemon41.prx, start_partyprobe41.bin etc) because a loaded prx cant be overwritten.
