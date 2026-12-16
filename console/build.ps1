# build: dist\psnprobe.prx (shellui) + dist\start.bin (goldhen :9090 starter).
$ErrorActionPreference = 'Continue'
Set-Location $PSScriptRoot
$OO = $env:OO_PS4_TOOLCHAIN
$GH = $env:GOLDHEN_SDK
$env:OO_PS4_TOOLCHAIN = $OO
$env:Path = "C:\Program Files\LLVM\bin;$env:Path"
New-Item -ItemType Directory -Force build, dist | Out-Null
$cflags = @('--target=x86_64-pc-freebsd12-elf','-std=c11','-fPIC','-funwind-tables','-mstackrealign','-O1',
            '-Wall','-include','sched.h','-isysroot',$OO,"-I$GH\include","-I$OO\include")
function cc($src,$obj) { & clang @cflags -c $src -o $obj; if ($LASTEXITCODE) { throw "cc $src" } }
cc "$GH\crt\crtprx.c" build\crtprx.o
cc "$GH\source\GoldHEN.c" build\GoldHEN.o
cc "$GH\source\Syscall.c" build\Syscall.o
cc "$GH\source\HDE64.c" build\HDE64.o
cc src\probe.c build\probe.o
& clang --target=x86_64-pc-freebsd12-elf -fPIC -c src\pool.S -o build\pool.o; if ($LASTEXITCODE) { throw 'asm' }
$ld = @('-m','elf_x86_64','-pie','--script',"$OO\link.x",'-e','_init','--eh-frame-hdr','-z','max-page-size=0x4000','-z','common-page-size=0x4000',"-L$OO\lib")
$objs = 'build\crtprx.o','build\GoldHEN.o','build\Syscall.o','build\HDE64.o','build\probe.o','build\pool.o'
$libs = '-Lbuild','-lSceLibcInternal','-lkernel'
$plibs = '-Lbuild','-lSceHttp','-lSceSsl','-lSceNet','-lSceSysmodule','-lSceUserService','-lSceLibcInternal','-lkernel'
& ld.lld @ld @objs @plibs -o build\psnprobe.elf; if ($LASTEXITCODE) { throw 'link' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\psnprobe.elf" "-out=build\psnprobe.oelf" "--lib=dist\psnprobe.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself' }
# starter payload - flat bin, PIC, no libc
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone -c payload\start.c -o build\start.o
if ($LASTEXITCODE) { throw 'payload cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start.o -o build\start.elf; if ($LASTEXITCODE) { throw 'payload ld' }
& llvm-objcopy -O binary build\start.elf dist\start.bin; if ($LASTEXITCODE) { throw 'objcopy' }
# shell restart + starter (clears loaded probes without rebooting)
cc src\restart.c build\restart.o
& ld.lld @ld 'build\crtprx.o' 'build\Syscall.o' 'build\restart.o' @libs -o build\shellrestart.elf; if ($LASTEXITCODE) { throw 'link restart' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\shellrestart.elf" "-out=build\shellrestart.oelf" "--lib=dist\shellrestart.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself restart' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_RESTART' -c payload\start.c -o build\start_restart.o
if ($LASTEXITCODE) { throw 'payload2 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_restart.o -o build\start_restart.elf; if ($LASTEXITCODE) { throw 'payload2 ld' }
& llvm-objcopy -O binary build\start_restart.elf dist\start_restart.bin; if ($LASTEXITCODE) { throw 'objcopy2' }
# memscan + starter
cc src\memscan.c build\memscan.o
& ld.lld @ld 'build\crtprx.o' 'build\memscan.o' @libs -o build\memscan.elf; if ($LASTEXITCODE) { throw 'link memscan' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\memscan.elf" "-out=build\memscan.oelf" "--lib=dist\memscan.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself memscan' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_SCAN' -c payload\start.c -o build\start_scan.o
if ($LASTEXITCODE) { throw 'payload3 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_scan.o -o build\start_scan.elf; if ($LASTEXITCODE) { throw 'payload3 ld' }
& llvm-objcopy -O binary build\start_scan.elf dist\start_scan.bin; if ($LASTEXITCODE) { throw 'objcopy3' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_WEB3' -c payload\start.c -o build\start_web3.o; if ($LASTEXITCODE) { throw 'web3 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_web3.o -o build\start_web3.elf; if ($LASTEXITCODE) { throw 'web3 ld' }
& llvm-objcopy -O binary build\start_web3.elf dist\start_web3.bin; if ($LASTEXITCODE) { throw 'web3 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_WEB4' -c payload\start.c -o build\start_web4.o; if ($LASTEXITCODE) { throw 'web4 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_web4.o -o build\start_web4.elf; if ($LASTEXITCODE) { throw 'web4 ld' }
& llvm-objcopy -O binary build\start_web4.elf dist\start_web4.bin; if ($LASTEXITCODE) { throw 'web4 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_SCAN2' -c payload\start.c -o build\start_scan2.o; if ($LASTEXITCODE) { throw 'scan2 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_scan2.o -o build\start_scan2.elf; if ($LASTEXITCODE) { throw 'scan2 ld' }
& llvm-objcopy -O binary build\start_scan2.elf dist\start_scan2.bin; if ($LASTEXITCODE) { throw 'scan2 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_SCAN3' -c payload\start.c -o build\start_scan3.o; if ($LASTEXITCODE) { throw 'scan3 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_scan3.o -o build\start_scan3.elf; if ($LASTEXITCODE) { throw 'scan3 ld' }
& llvm-objcopy -O binary build\start_scan3.elf dist\start_scan3.bin; if ($LASTEXITCODE) { throw 'scan3 objcopy' }
# read only scan for shellcore + starter
& clang @cflags '-DSCAN_CORE' -c src\memscan.c -o build\memscan_core.o; if ($LASTEXITCODE) { throw 'cc memscan_core' }
& ld.lld @ld 'build\crtprx.o' 'build\memscan_core.o' @libs -o build\memscan_core.elf; if ($LASTEXITCODE) { throw 'link memscan_core' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\memscan_core.elf" "-out=build\memscan_core.oelf" "--lib=dist\memscan_core.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself memscan_core' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_SCAN_CORE' -c payload\start.c -o build\start_scan_core.o
if ($LASTEXITCODE) { throw 'payload4 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_scan_core.o -o build\start_scan_core.elf; if ($LASTEXITCODE) { throw 'payload4 ld' }
& llvm-objcopy -O binary build\start_scan_core.elf dist\start_scan_core.bin; if ($LASTEXITCODE) { throw 'objcopy4' }
# psn manager tracer (TRACE_MODE, 96 slot pools) + starter
& clang @cflags '-DTRACE_MODE' '-DPOOL_SLOTS=144' -Isrc -c src\probe.c -o build\trace.o; if ($LASTEXITCODE) { throw 'cc trace' }
& clang --target=x86_64-pc-freebsd12-elf -fPIC '-DTRACE_MODE' '-DPOOL_SLOTS=144' -c src\pool.S -o build\tpool.o; if ($LASTEXITCODE) { throw 'asm tpool' }
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\trace.o' 'build\tpool.o' @libs -o build\psntrace.elf; if ($LASTEXITCODE) { throw 'link trace' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\psntrace.elf" "-out=build\psntrace.oelf" "--lib=dist\psntrace.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself trace' }
# full probe for ScePartyDaemon - /data paths, logs to /data/GoldHEN/psnparty.log
& clang @cflags '-DDAEMON_MODE' '-DPOOL_SLOTS=128' -Isrc -c src\probe.c -o build\daemon.o; if ($LASTEXITCODE) { throw 'cc daemon' }
& clang --target=x86_64-pc-freebsd12-elf -fPIC '-DPOOL_SLOTS=128' -c src\pool.S -o build\dpool.o; if ($LASTEXITCODE) { throw 'asm dpool' }
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\daemon.o' 'build\dpool.o' @plibs -o build\psndaemon.elf; if ($LASTEXITCODE) { throw 'link daemon' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\psndaemon.elf" "-out=build\psndaemon.oelf" "--lib=dist\psndaemon.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself daemon' }
# daemon tracer (logs to /data/GoldHEN/psncore.log) + starter
& clang @cflags '-DTRACE_MODE' '-DTRACE_CORE' '-DPOOL_SLOTS=144' -Isrc -c src\probe.c -o build\tracec.o; if ($LASTEXITCODE) { throw 'cc tracec' }
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\tracec.o' 'build\tpool.o' @libs -o build\psntracec.elf; if ($LASTEXITCODE) { throw 'link tracec' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\psntracec.elf" "-out=build\psntracec.oelf" "--lib=dist\psntracec.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself tracec' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_TRACE' -c payload\start.c -o build\start_trace.o
if ($LASTEXITCODE) { throw 'payload5 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_trace.o -o build\start_trace.elf; if ($LASTEXITCODE) { throw 'payload5 ld' }
& llvm-objcopy -O binary build\start_trace.elf dist\start_trace.bin; if ($LASTEXITCODE) { throw 'objcopy5' }
# c# webview hooks (MONO_MODE, links shell mono) + starter
& clang @cflags '-DMONO_MODE' -Isrc -c src\probe.c -o build\web.o; if ($LASTEXITCODE) { throw 'cc web' }
$weblibs = '-Lbuild','-lmonosgen','-lSceUserService','-lSceLibcInternal','-lkernel'
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\web.o' 'build\pool.o' @weblibs -o build\psnweb.elf; if ($LASTEXITCODE) { throw 'link web' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\psnweb.elf" "-out=build\psnweb.oelf" "--lib=dist\psnweb.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself web' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_WEB' -c payload\start.c -o build\start_web.o
if ($LASTEXITCODE) { throw 'payload6 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_web.o -o build\start_web.elf; if ($LASTEXITCODE) { throw 'payload6 ld' }
& llvm-objcopy -O binary build\start_web.elf dist\start_web.bin; if ($LASTEXITCODE) { throw 'objcopy6' }
# keeper (shellcore) - loads the psn layer into each new shellui + starter
& clang @cflags -Isrc -c src\keeper.c -o build\keeper.o; if ($LASTEXITCODE) { throw 'cc keeper' }
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\keeper.o' @libs -o build\psnkeeper.elf; if ($LASTEXITCODE) { throw 'link keeper' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\psnkeeper.elf" "-out=build\psnkeeper.oelf" "--lib=dist\psnkeeper.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself keeper' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_KEEPER' -c payload\start.c -o build\start_keeper.o; if ($LASTEXITCODE) { throw 'keeper start cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_keeper.o -o build\start_keeper.elf; if ($LASTEXITCODE) { throw 'keeper start ld' }
& llvm-objcopy -O binary build\start_keeper.elf dist\start_keeper.bin; if ($LASTEXITCODE) { throw 'keeper start objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTY' -c payload\start.c -o build\start_party.o; if ($LASTEXITCODE) { throw 'party cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_party.o -o build\start_party.elf; if ($LASTEXITCODE) { throw 'party ld' }
& llvm-objcopy -O binary build\start_party.elf dist\start_party.bin; if ($LASTEXITCODE) { throw 'party objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE' -c payload\start.c -o build\start_partyprobe.o; if ($LASTEXITCODE) { throw 'pprobe cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe.o -o build\start_partyprobe.elf; if ($LASTEXITCODE) { throw 'pprobe ld' }
& llvm-objcopy -O binary build\start_partyprobe.elf dist\start_partyprobe.bin; if ($LASTEXITCODE) { throw 'pprobe objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE2' -c payload\start.c -o build\start_partyprobe2.o; if ($LASTEXITCODE) { throw 'pprobe2 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe2.o -o build\start_partyprobe2.elf; if ($LASTEXITCODE) { throw 'pprobe2 ld' }
& llvm-objcopy -O binary build\start_partyprobe2.elf dist\start_partyprobe2.bin; if ($LASTEXITCODE) { throw 'pprobe2 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE3' -c payload\start.c -o build\start_partyprobe3.o; if ($LASTEXITCODE) { throw 'pprobe3 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe3.o -o build\start_partyprobe3.elf; if ($LASTEXITCODE) { throw 'pprobe3 ld' }
& llvm-objcopy -O binary build\start_partyprobe3.elf dist\start_partyprobe3.bin; if ($LASTEXITCODE) { throw 'pprobe3 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE4' -c payload\start.c -o build\start_partyprobe4.o; if ($LASTEXITCODE) { throw 'pprobe4 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe4.o -o build\start_partyprobe4.elf; if ($LASTEXITCODE) { throw 'pprobe4 ld' }
& llvm-objcopy -O binary build\start_partyprobe4.elf dist\start_partyprobe4.bin; if ($LASTEXITCODE) { throw 'pprobe4 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE5' -c payload\start.c -o build\start_partyprobe5.o; if ($LASTEXITCODE) { throw 'pprobe5 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe5.o -o build\start_partyprobe5.elf; if ($LASTEXITCODE) { throw 'pprobe5 ld' }
& llvm-objcopy -O binary build\start_partyprobe5.elf dist\start_partyprobe5.bin; if ($LASTEXITCODE) { throw 'pprobe5 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE6' -c payload\start.c -o build\start_partyprobe6.o; if ($LASTEXITCODE) { throw 'pprobe6 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe6.o -o build\start_partyprobe6.elf; if ($LASTEXITCODE) { throw 'pprobe6 ld' }
& llvm-objcopy -O binary build\start_partyprobe6.elf dist\start_partyprobe6.bin; if ($LASTEXITCODE) { throw 'pprobe6 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE7' -c payload\start.c -o build\start_partyprobe7.o; if ($LASTEXITCODE) { throw 'pprobe7 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe7.o -o build\start_partyprobe7.elf; if ($LASTEXITCODE) { throw 'pprobe7 ld' }
& llvm-objcopy -O binary build\start_partyprobe7.elf dist\start_partyprobe7.bin; if ($LASTEXITCODE) { throw 'pprobe7 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE8' -c payload\start.c -o build\start_partyprobe8.o; if ($LASTEXITCODE) { throw 'pprobe8 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe8.o -o build\start_partyprobe8.elf; if ($LASTEXITCODE) { throw 'pprobe8 ld' }
& llvm-objcopy -O binary build\start_partyprobe8.elf dist\start_partyprobe8.bin; if ($LASTEXITCODE) { throw 'pprobe8 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE9' -c payload\start.c -o build\start_partyprobe9.o; if ($LASTEXITCODE) { throw 'pprobe9 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe9.o -o build\start_partyprobe9.elf; if ($LASTEXITCODE) { throw 'pprobe9 ld' }
& llvm-objcopy -O binary build\start_partyprobe9.elf dist\start_partyprobe9.bin; if ($LASTEXITCODE) { throw 'pprobe9 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE10' -c payload\start.c -o build\start_partyprobe10.o; if ($LASTEXITCODE) { throw 'pprobe10 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe10.o -o build\start_partyprobe10.elf; if ($LASTEXITCODE) { throw 'pprobe10 ld' }
& llvm-objcopy -O binary build\start_partyprobe10.elf dist\start_partyprobe10.bin; if ($LASTEXITCODE) { throw 'pprobe10 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE11' -c payload\start.c -o build\start_partyprobe11.o; if ($LASTEXITCODE) { throw 'pprobe11 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe11.o -o build\start_partyprobe11.elf; if ($LASTEXITCODE) { throw 'pprobe11 ld' }
& llvm-objcopy -O binary build\start_partyprobe11.elf dist\start_partyprobe11.bin; if ($LASTEXITCODE) { throw 'pprobe11 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE12' -c payload\start.c -o build\start_partyprobe12.o; if ($LASTEXITCODE) { throw 'pprobe12 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe12.o -o build\start_partyprobe12.elf; if ($LASTEXITCODE) { throw 'pprobe12 ld' }
& llvm-objcopy -O binary build\start_partyprobe12.elf dist\start_partyprobe12.bin; if ($LASTEXITCODE) { throw 'pprobe12 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE13' -c payload\start.c -o build\start_partyprobe13.o; if ($LASTEXITCODE) { throw 'pprobe13 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe13.o -o build\start_partyprobe13.elf; if ($LASTEXITCODE) { throw 'pprobe13 ld' }
& llvm-objcopy -O binary build\start_partyprobe13.elf dist\start_partyprobe13.bin; if ($LASTEXITCODE) { throw 'pprobe13 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE14' -c payload\start.c -o build\start_partyprobe14.o; if ($LASTEXITCODE) { throw 'pprobe14 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe14.o -o build\start_partyprobe14.elf; if ($LASTEXITCODE) { throw 'pprobe14 ld' }
& llvm-objcopy -O binary build\start_partyprobe14.elf dist\start_partyprobe14.bin; if ($LASTEXITCODE) { throw 'pprobe14 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE15' -c payload\start.c -o build\start_partyprobe15.o; if ($LASTEXITCODE) { throw 'pprobe15 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe15.o -o build\start_partyprobe15.elf; if ($LASTEXITCODE) { throw 'pprobe15 ld' }
& llvm-objcopy -O binary build\start_partyprobe15.elf dist\start_partyprobe15.bin; if ($LASTEXITCODE) { throw 'pprobe15 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE16' -c payload\start.c -o build\start_partyprobe16.o; if ($LASTEXITCODE) { throw 'pprobe16 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe16.o -o build\start_partyprobe16.elf; if ($LASTEXITCODE) { throw 'pprobe16 ld' }
& llvm-objcopy -O binary build\start_partyprobe16.elf dist\start_partyprobe16.bin; if ($LASTEXITCODE) { throw 'pprobe16 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE17' -c payload\start.c -o build\start_partyprobe17.o; if ($LASTEXITCODE) { throw 'pprobe17 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe17.o -o build\start_partyprobe17.elf; if ($LASTEXITCODE) { throw 'pprobe17 ld' }
& llvm-objcopy -O binary build\start_partyprobe17.elf dist\start_partyprobe17.bin; if ($LASTEXITCODE) { throw 'pprobe17 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE18' -c payload\start.c -o build\start_partyprobe18.o; if ($LASTEXITCODE) { throw 'pprobe18 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe18.o -o build\start_partyprobe18.elf; if ($LASTEXITCODE) { throw 'pprobe18 ld' }
& llvm-objcopy -O binary build\start_partyprobe18.elf dist\start_partyprobe18.bin; if ($LASTEXITCODE) { throw 'pprobe18 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE19' -c payload\start.c -o build\start_partyprobe19.o; if ($LASTEXITCODE) { throw 'pprobe19 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe19.o -o build\start_partyprobe19.elf; if ($LASTEXITCODE) { throw 'pprobe19 ld' }
& llvm-objcopy -O binary build\start_partyprobe19.elf dist\start_partyprobe19.bin; if ($LASTEXITCODE) { throw 'pprobe19 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE20' -c payload\start.c -o build\start_partyprobe20.o; if ($LASTEXITCODE) { throw 'pprobe20 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe20.o -o build\start_partyprobe20.elf; if ($LASTEXITCODE) { throw 'pprobe20 ld' }
& llvm-objcopy -O binary build\start_partyprobe20.elf dist\start_partyprobe20.bin; if ($LASTEXITCODE) { throw 'pprobe20 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE21' -c payload\start.c -o build\start_partyprobe21.o; if ($LASTEXITCODE) { throw 'pprobe21 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe21.o -o build\start_partyprobe21.elf; if ($LASTEXITCODE) { throw 'pprobe21 ld' }
& llvm-objcopy -O binary build\start_partyprobe21.elf dist\start_partyprobe21.bin; if ($LASTEXITCODE) { throw 'pprobe21 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE22' -c payload\start.c -o build\start_partyprobe22.o; if ($LASTEXITCODE) { throw 'pprobe22 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe22.o -o build\start_partyprobe22.elf; if ($LASTEXITCODE) { throw 'pprobe22 ld' }
& llvm-objcopy -O binary build\start_partyprobe22.elf dist\start_partyprobe22.bin; if ($LASTEXITCODE) { throw 'pprobe22 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE23' -c payload\start.c -o build\start_partyprobe23.o; if ($LASTEXITCODE) { throw 'pprobe23 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe23.o -o build\start_partyprobe23.elf; if ($LASTEXITCODE) { throw 'pprobe23 ld' }
& llvm-objcopy -O binary build\start_partyprobe23.elf dist\start_partyprobe23.bin; if ($LASTEXITCODE) { throw 'pprobe23 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE24' -c payload\start.c -o build\start_partyprobe24.o; if ($LASTEXITCODE) { throw 'pprobe24 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe24.o -o build\start_partyprobe24.elf; if ($LASTEXITCODE) { throw 'pprobe24 ld' }
& llvm-objcopy -O binary build\start_partyprobe24.elf dist\start_partyprobe24.bin; if ($LASTEXITCODE) { throw 'pprobe24 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE25' -c payload\start.c -o build\start_partyprobe25.o; if ($LASTEXITCODE) { throw 'pprobe25 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe25.o -o build\start_partyprobe25.elf; if ($LASTEXITCODE) { throw 'pprobe25 ld' }
& llvm-objcopy -O binary build\start_partyprobe25.elf dist\start_partyprobe25.bin; if ($LASTEXITCODE) { throw 'pprobe25 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE26' -c payload\start.c -o build\start_partyprobe26.o; if ($LASTEXITCODE) { throw 'pprobe26 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe26.o -o build\start_partyprobe26.elf; if ($LASTEXITCODE) { throw 'pprobe26 ld' }
& llvm-objcopy -O binary build\start_partyprobe26.elf dist\start_partyprobe26.bin; if ($LASTEXITCODE) { throw 'pprobe26 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE27' -c payload\start.c -o build\start_partyprobe27.o; if ($LASTEXITCODE) { throw 'pprobe27 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe27.o -o build\start_partyprobe27.elf; if ($LASTEXITCODE) { throw 'pprobe27 ld' }
& llvm-objcopy -O binary build\start_partyprobe27.elf dist\start_partyprobe27.bin; if ($LASTEXITCODE) { throw 'pprobe27 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE28' -c payload\start.c -o build\start_partyprobe28.o; if ($LASTEXITCODE) { throw 'pprobe28 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe28.o -o build\start_partyprobe28.elf; if ($LASTEXITCODE) { throw 'pprobe28 ld' }
& llvm-objcopy -O binary build\start_partyprobe28.elf dist\start_partyprobe28.bin; if ($LASTEXITCODE) { throw 'pprobe28 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE29' -c payload\start.c -o build\start_partyprobe29.o; if ($LASTEXITCODE) { throw 'pprobe29 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe29.o -o build\start_partyprobe29.elf; if ($LASTEXITCODE) { throw 'pprobe29 ld' }
& llvm-objcopy -O binary build\start_partyprobe29.elf dist\start_partyprobe29.bin; if ($LASTEXITCODE) { throw 'pprobe29 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE30' -c payload\start.c -o build\start_partyprobe30.o; if ($LASTEXITCODE) { throw 'pprobe30 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe30.o -o build\start_partyprobe30.elf; if ($LASTEXITCODE) { throw 'pprobe30 ld' }
& llvm-objcopy -O binary build\start_partyprobe30.elf dist\start_partyprobe30.bin; if ($LASTEXITCODE) { throw 'pprobe30 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE31' -c payload\start.c -o build\start_partyprobe31.o; if ($LASTEXITCODE) { throw 'pprobe31 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe31.o -o build\start_partyprobe31.elf; if ($LASTEXITCODE) { throw 'pprobe31 ld' }
& llvm-objcopy -O binary build\start_partyprobe31.elf dist\start_partyprobe31.bin; if ($LASTEXITCODE) { throw 'pprobe31 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE32' -c payload\start.c -o build\start_partyprobe32.o; if ($LASTEXITCODE) { throw 'pprobe32 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe32.o -o build\start_partyprobe32.elf; if ($LASTEXITCODE) { throw 'pprobe32 ld' }
& llvm-objcopy -O binary build\start_partyprobe32.elf dist\start_partyprobe32.bin; if ($LASTEXITCODE) { throw 'pprobe32 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE33' -c payload\start.c -o build\start_partyprobe33.o; if ($LASTEXITCODE) { throw 'pprobe33 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe33.o -o build\start_partyprobe33.elf; if ($LASTEXITCODE) { throw 'pprobe33 ld' }
& llvm-objcopy -O binary build\start_partyprobe33.elf dist\start_partyprobe33.bin; if ($LASTEXITCODE) { throw 'pprobe33 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE34' -c payload\start.c -o build\start_partyprobe34.o; if ($LASTEXITCODE) { throw 'pprobe34 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe34.o -o build\start_partyprobe34.elf; if ($LASTEXITCODE) { throw 'pprobe34 ld' }
& llvm-objcopy -O binary build\start_partyprobe34.elf dist\start_partyprobe34.bin; if ($LASTEXITCODE) { throw 'pprobe34 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE35' -c payload\start.c -o build\start_partyprobe35.o; if ($LASTEXITCODE) { throw 'pprobe35 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe35.o -o build\start_partyprobe35.elf; if ($LASTEXITCODE) { throw 'pprobe35 ld' }
& llvm-objcopy -O binary build\start_partyprobe35.elf dist\start_partyprobe35.bin; if ($LASTEXITCODE) { throw 'pprobe35 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE36' -c payload\start.c -o build\start_partyprobe36.o; if ($LASTEXITCODE) { throw 'pprobe36 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe36.o -o build\start_partyprobe36.elf; if ($LASTEXITCODE) { throw 'pprobe36 ld' }
& llvm-objcopy -O binary build\start_partyprobe36.elf dist\start_partyprobe36.bin; if ($LASTEXITCODE) { throw 'pprobe36 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE37' -c payload\start.c -o build\start_partyprobe37.o; if ($LASTEXITCODE) { throw 'pprobe37 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe37.o -o build\start_partyprobe37.elf; if ($LASTEXITCODE) { throw 'pprobe37 ld' }
& llvm-objcopy -O binary build\start_partyprobe37.elf dist\start_partyprobe37.bin; if ($LASTEXITCODE) { throw 'pprobe37 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE38' -c payload\start.c -o build\start_partyprobe38.o; if ($LASTEXITCODE) { throw 'pprobe38 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe38.o -o build\start_partyprobe38.elf; if ($LASTEXITCODE) { throw 'pprobe38 ld' }
& llvm-objcopy -O binary build\start_partyprobe38.elf dist\start_partyprobe38.bin; if ($LASTEXITCODE) { throw 'pprobe38 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE39' -c payload\start.c -o build\start_partyprobe39.o; if ($LASTEXITCODE) { throw 'pprobe39 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe39.o -o build\start_partyprobe39.elf; if ($LASTEXITCODE) { throw 'pprobe39 ld' }
& llvm-objcopy -O binary build\start_partyprobe39.elf dist\start_partyprobe39.bin; if ($LASTEXITCODE) { throw 'pprobe39 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE40' -c payload\start.c -o build\start_partyprobe40.o; if ($LASTEXITCODE) { throw 'pprobe40 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe40.o -o build\start_partyprobe40.elf; if ($LASTEXITCODE) { throw 'pprobe40 ld' }
& llvm-objcopy -O binary build\start_partyprobe40.elf dist\start_partyprobe40.bin; if ($LASTEXITCODE) { throw 'pprobe40 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYPROBE41' -c payload\start.c -o build\start_partyprobe41.o; if ($LASTEXITCODE) { throw 'pprobe41 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partyprobe41.o -o build\start_partyprobe41.elf; if ($LASTEXITCODE) { throw 'pprobe41 ld' }
& llvm-objcopy -O binary build\start_partyprobe41.elf dist\start_partyprobe41.bin; if ($LASTEXITCODE) { throw 'pprobe41 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYKILL' -c payload\start.c -o build\start_partykill.o; if ($LASTEXITCODE) { throw 'pkill cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partykill.o -o build\start_partykill.elf; if ($LASTEXITCODE) { throw 'pkill ld' }
& llvm-objcopy -O binary build\start_partykill.elf dist\start_partykill.bin; if ($LASTEXITCODE) { throw 'pkill objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYTRACE2' -c payload\start.c -o build\start_partytrace2.o; if ($LASTEXITCODE) { throw 'ptrace2 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partytrace2.o -o build\start_partytrace2.elf; if ($LASTEXITCODE) { throw 'ptrace2 ld' }
& llvm-objcopy -O binary build\start_partytrace2.elf dist\start_partytrace2.bin; if ($LASTEXITCODE) { throw 'ptrace2 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYTRACE3' -c payload\start.c -o build\start_partytrace3.o; if ($LASTEXITCODE) { throw 'ptrace3 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partytrace3.o -o build\start_partytrace3.elf; if ($LASTEXITCODE) { throw 'ptrace3 ld' }
& llvm-objcopy -O binary build\start_partytrace3.elf dist\start_partytrace3.bin; if ($LASTEXITCODE) { throw 'ptrace3 objcopy' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PARTYTRACE' -c payload\start.c -o build\start_partytrace.o; if ($LASTEXITCODE) { throw 'ptrace cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_partytrace.o -o build\start_partytrace.elf; if ($LASTEXITCODE) { throw 'ptrace ld' }
& llvm-objcopy -O binary build\start_partytrace.elf dist\start_partytrace.bin; if ($LASTEXITCODE) { throw 'ptrace objcopy' }
# shellcore log only probe (CORE_MODE) + starter
& clang @cflags '-DCORE_MODE' -Isrc -c src\probe.c -o build\core.o; if ($LASTEXITCODE) { throw 'cc core' }
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\core.o' 'build\pool.o' @libs -o build\psncore.elf; if ($LASTEXITCODE) { throw 'link core' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\psncore.elf" "-out=build\psncore.oelf" "--lib=dist\psncore.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself core' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_CORE' -c payload\start.c -o build\start_core.o
if ($LASTEXITCODE) { throw 'payload7 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_core.o -o build\start_core.elf; if ($LASTEXITCODE) { throw 'payload7 ld' }
& llvm-objcopy -O binary build\start_core.elf dist\start_core.bin; if ($LASTEXITCODE) { throw 'objcopy7' }
# js dumper + starter
cc src\jsdump.c build\jsdump.o
& ld.lld @ld 'build\crtprx.o' 'build\jsdump.o' @libs -o build\jsdump.elf; if ($LASTEXITCODE) { throw 'link jsdump' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\jsdump.elf" "-out=build\jsdump.oelf" "--lib=dist\jsdump.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself jsdump' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_JS' -c payload\start.c -o build\start_js.o
if ($LASTEXITCODE) { throw 'payload8 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_js.o -o build\start_js.elf; if ($LASTEXITCODE) { throw 'payload8 ld' }
& llvm-objcopy -O binary build\start_js.elf dist\start_js.bin; if ($LASTEXITCODE) { throw 'objcopy8' }
# plain http logger (HTTP_MODE) + starter
& clang @cflags '-DHTTP_MODE' -Isrc -c src\probe.c -o build\http.o; if ($LASTEXITCODE) { throw 'cc http' }
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\http.o' 'build\pool.o' @libs -o build\psnhttp.elf; if ($LASTEXITCODE) { throw 'link http' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\psnhttp.elf" "-out=build\psnhttp.oelf" "--lib=dist\psnhttp.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself http' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_HTTP' -c payload\start.c -o build\start_http.o
if ($LASTEXITCODE) { throw 'payload9 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_http.o -o build\start_http.elf; if ($LASTEXITCODE) { throw 'payload9 ld' }
& llvm-objcopy -O binary build\start_http.elf dist\start_http.bin; if ($LASTEXITCODE) { throw 'objcopy9' }
# c# method tracer (MTRACE_MODE, 720 slot pools, mono) + starter
& clang @cflags '-DMTRACE_MODE' '-DPOOL_SLOTS=720' -Isrc -c src\probe.c -o build\mtrace.o; if ($LASTEXITCODE) { throw 'cc mtrace' }
& clang --target=x86_64-pc-freebsd12-elf -fPIC '-DTRACE_MODE' '-DPOOL_SLOTS=720' -c src\pool.S -o build\mpool.o; if ($LASTEXITCODE) { throw 'asm mpool' }
$mlibs = '-Lbuild','-lmonosgen','-lSceLibcInternal','-lkernel'
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\mtrace.o' 'build\mpool.o' @mlibs -o build\mtrace.elf; if ($LASTEXITCODE) { throw 'link mtrace' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\mtrace.elf" "-out=build\mtrace.oelf" "--lib=dist\mtrace.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself mtrace' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_MTRACE' -c payload\start.c -o build\start_mtrace.o
if ($LASTEXITCODE) { throw 'payload10 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_mtrace.o -o build\start_mtrace.elf; if ($LASTEXITCODE) { throw 'payload10 ld' }
& llvm-objcopy -O binary build\start_mtrace.elf dist\start_mtrace.bin; if ($LASTEXITCODE) { throw 'objcopy10' }
# method tracer set 2 (sonys psn wrapper assemblies) + starter
& clang @cflags '-DMTRACE_MODE' '-DMT_SET2' '-DPOOL_SLOTS=720' -Isrc -c src\probe.c -o build\mtrace2.o; if ($LASTEXITCODE) { throw 'cc mtrace2' }
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\mtrace2.o' 'build\mpool.o' @mlibs -o build\mtrace2.elf; if ($LASTEXITCODE) { throw 'link mtrace2' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\mtrace2.elf" "-out=build\mtrace2.oelf" "--lib=dist\mtrace2.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself mtrace2' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_MTRACE2' -c payload\start.c -o build\start_mtrace2.o
if ($LASTEXITCODE) { throw 'payload11 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_mtrace2.o -o build\start_mtrace2.elf; if ($LASTEXITCODE) { throw 'payload11 ld' }
& llvm-objcopy -O binary build\start_mtrace2.elf dist\start_mtrace2.bin; if ($LASTEXITCODE) { throw 'objcopy11' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_MTRACE3' -c payload\start.c -o build\start_mtrace3.o
if ($LASTEXITCODE) { throw 'payload12 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_mtrace3.o -o build\start_mtrace3.elf; if ($LASTEXITCODE) { throw 'payload12 ld' }
& llvm-objcopy -O binary build\start_mtrace3.elf dist\start_mtrace3.bin; if ($LASTEXITCODE) { throw 'objcopy12' }
# method disasm helper (MDIS_MODE, mono) + starter
& clang @cflags '-DMDIS_MODE' -Isrc -c src\probe.c -o build\mdis.o; if ($LASTEXITCODE) { throw 'cc mdis' }
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\mdis.o' 'build\pool.o' @mlibs -o build\mdis.elf; if ($LASTEXITCODE) { throw 'link mdis' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\mdis.elf" "-out=build\mdis.oelf" "--lib=dist\mdis.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself mdis' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_MDIS' -c payload\start.c -o build\start_mdis.o
if ($LASTEXITCODE) { throw 'payload13 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_mdis.o -o build\start_mdis.elf; if ($LASTEXITCODE) { throw 'payload13 ld' }
& llvm-objcopy -O binary build\start_mdis.elf dist\start_mdis.bin; if ($LASTEXITCODE) { throw 'objcopy13' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_WEB2' -c payload\start.c -o build\start_web2.o
if ($LASTEXITCODE) { throw 'payload14 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_web2.o -o build\start_web2.elf; if ($LASTEXITCODE) { throw 'payload14 ld' }
& llvm-objcopy -O binary build\start_web2.elf dist\start_web2.bin; if ($LASTEXITCODE) { throw 'objcopy14' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PROBE2' -c payload\start.c -o build\start_probe2.o
if ($LASTEXITCODE) { throw 'payload15 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_probe2.o -o build\start_probe2.elf; if ($LASTEXITCODE) { throw 'payload15 ld' }
& llvm-objcopy -O binary build\start_probe2.elf dist\start_probe2.bin; if ($LASTEXITCODE) { throw 'objcopy15' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PROBE3' -c payload\start.c -o build\start_probe3.o
if ($LASTEXITCODE) { throw 'payload16 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_probe3.o -o build\start_probe3.elf; if ($LASTEXITCODE) { throw 'payload16 ld' }
& llvm-objcopy -O binary build\start_probe3.elf dist\start_probe3.bin; if ($LASTEXITCODE) { throw 'objcopy16' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PROBE4' -c payload\start.c -o build\start_probe4.o
if ($LASTEXITCODE) { throw 'payload17 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_probe4.o -o build\start_probe4.elf; if ($LASTEXITCODE) { throw 'payload17 ld' }
& llvm-objcopy -O binary build\start_probe4.elf dist\start_probe4.bin; if ($LASTEXITCODE) { throw 'objcopy17' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_PROBE5' -c payload\start.c -o build\start_probe5.o
if ($LASTEXITCODE) { throw 'payload18 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_probe5.o -o build\start_probe5.elf; if ($LASTEXITCODE) { throw 'payload18 ld' }
& llvm-objcopy -O binary build\start_probe5.elf dist\start_probe5.bin; if ($LASTEXITCODE) { throw 'objcopy18' }
# only traces methods listed in mtrace.txt + starter
& clang @cflags '-DMTRACE_MODE' '-DMT_LIST' '-DPOOL_SLOTS=720' -Isrc -c src\probe.c -o build\mtlist.o; if ($LASTEXITCODE) { throw 'cc mtlist' }
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\mtlist.o' 'build\mpool.o' @mlibs -o build\mtlist.elf; if ($LASTEXITCODE) { throw 'link mtlist' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\mtlist.elf" "-out=build\mtlist.oelf" "--lib=dist\mtlist.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself mtlist' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_MTLIST' -c payload\start.c -o build\start_mtlist.o
if ($LASTEXITCODE) { throw 'payload19 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_mtlist.o -o build\start_mtlist.elf; if ($LASTEXITCODE) { throw 'payload19 ld' }
& llvm-objcopy -O binary build\start_mtlist.elf dist\start_mtlist.bin; if ($LASTEXITCODE) { throw 'objcopy19' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_MTLIST2' -c payload\start.c -o build\start_mtlist2.o
if ($LASTEXITCODE) { throw 'payload20 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_mtlist2.o -o build\start_mtlist2.elf; if ($LASTEXITCODE) { throw 'payload20 ld' }
& llvm-objcopy -O binary build\start_mtlist2.elf dist\start_mtlist2.bin; if ($LASTEXITCODE) { throw 'objcopy20' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_MDIS2' -c payload\start.c -o build\start_mdis2.o
if ($LASTEXITCODE) { throw 'payload21 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_mdis2.o -o build\start_mdis2.elf; if ($LASTEXITCODE) { throw 'payload21 ld' }
& llvm-objcopy -O binary build\start_mdis2.elf dist\start_mdis2.bin; if ($LASTEXITCODE) { throw 'objcopy21' }
Get-Item dist\* | Select-Object Name, Length
# mono reflection dump (shellui)
& clang @cflags -Isrc -c src\lxdump.c -o build\lxdump.o; if ($LASTEXITCODE) { throw 'cc lxdump' }
& ld.lld @ld 'build\crtprx.o' 'build\lxdump.o' @mlibs -o build\lxdump.elf; if ($LASTEXITCODE) { throw 'link lxdump' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\lxdump.elf" "-out=build\lxdump.oelf" "--lib=dist\lxdump.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself lxdump' }

& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_LX505' -c payload\start.c -o build\start_lx505.o; if ($LASTEXITCODE) { throw 'lx505 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_lx505.o -o build\start_lx505.elf; if ($LASTEXITCODE) { throw 'lx505 ld' }
& llvm-objcopy -O binary build\start_lx505.elf dist\start_lx505.bin; if ($LASTEXITCODE) { throw 'lx505 objcopy' }

& clang @cflags '-DMONO_MODE' '-DTOPMENU_MODE' -Isrc -c src\probe.c -o build\topmenu.o; if ($LASTEXITCODE) { throw 'cc topmenu' }
& ld.lld @ld 'build\crtprx.o' 'build\GoldHEN.o' 'build\Syscall.o' 'build\HDE64.o' 'build\topmenu.o' 'build\pool.o' @weblibs -o build\topmenu.elf; if ($LASTEXITCODE) { throw 'link topmenu' }
& "$OO\bin\windows\create-fself.exe" -library-path=build "-in=build\topmenu.elf" "-out=build\topmenu.oelf" "--lib=dist\topmenu.prx" --paid 0x3800000000000011
if ($LASTEXITCODE) { throw 'fself topmenu' }
& clang --target=x86_64-unknown-freebsd -ffreestanding -fno-builtin -fno-stack-protector -fPIE -fvisibility=hidden -Os -mno-red-zone '-DPRX_TM505' -c payload\start.c -o build\start_tm505.o; if ($LASTEXITCODE) { throw 'tm505 cc' }
& ld.lld -m elf_x86_64 -static -nostdlib --no-dynamic-linker -T payload\payload.ld build\start_tm505.o -o build\start_tm505.elf; if ($LASTEXITCODE) { throw 'tm505 ld' }
& llvm-objcopy -O binary build\start_tm505.elf dist\start_tm505.bin; if ($LASTEXITCODE) { throw 'tm505 objcopy' }
