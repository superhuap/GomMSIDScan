# er2 GOM / MSID 扫描 DLL

一个独立的 Windows x64 DLL：在运行中的 Unity 游戏里定位 **GOM**
（GameObjectManager）全局槽和 **MSID**（`MsIdToPointer`）全局槽，
把扫描到的结构打印到控制台，然后自动从游戏进程卸载。

本项目刻意保持**独立**：不包含、不链接、也不依赖 `er2` 库或 GLM。
这里只借鉴公开的逆向偏移与算法，具体实现全部重写在 `src/ScanCore.cpp` 中。

**注射器不由本项目提供。** 请使用你信任的任意 DLL 注射器
（Xenos、Extreme Injector、Process Hacker、调试器等）把
`Er2GomMsidScan.dll` 注入游戏进程。

## 编译

### Windows / MSVC

```bat
cmake -S . -B build
cmake --build build --config Release
```

输出：

```
build\bin\Er2GomMsidScan.dll
```

DLL 使用静态 CRT（`/MT`）和 C++17，不依赖 VC 运行库。

### 在 macOS/Linux 上用 MinGW-w64 交叉编译

```bash
cmake -S . -B build-mingw \
  -DCMAKE_SYSTEM_NAME=Windows \
  -DCMAKE_CXX_COMPILER=x86_64-w64-mingw32-g++
cmake --build build-mingw -j4
```

## 使用方法

1. 启动游戏，等待进入已经加载了场景的状态（扫描至少需要一个存活的
   GameObject）。
2. 用你自己的注射器注入 `Er2GomMsidScan.dll`。
3. 在弹出的控制台窗口中查看报告。
4. 看完后随时关闭控制台，游戏不会退出。

不需要配置注射器，也不需要共享内存或命令行参数。

## 控制台行为

DLL 需要控制台输出，但不能让游戏一直挂在控制台上：

1. 如果游戏没有控制台，DLL 调用 `AllocConsole()` 创建一个。
2. 执行扫描并打印报告。
3. 如果控制台是 DLL 创建的，先启动一个 keeper 进程
   （`cmd.exe /c pause`）继承该控制台。
4. 调用 `FreeConsole()`，让游戏与控制台分离。
5. 通过 `FreeLibraryAndExitThread` 卸载自身。

第 3 步之后，控制台由 keeper 进程持有，所以 DLL 卸载后窗口仍然存在。
关闭窗口只会结束 keeper；游戏已经分离，不受影响。

如果游戏本来就有控制台（例如从终端启动），DLL 会直接复用并让游戏分离，
关闭控制台同样不会关闭游戏。

## 报告说明

```
[CONTEXT]
  pid           : 12345
  runtime       : IL2CPP
  UnityPlayer   : 0x7FF... (size=0x...)

[GOM]
  status        : OK (1234 ms, method=section_heuristic)
  slot_va       : 0x7FF...
  slot_rva      : 0x...
  manager       : 0x...
  candidate     : score=... list_steps=... valid_buckets=...
  buckets_ptr   : 0x...
  bucket_count  : ...
  local_list    : 0x...
  bucket sample : ...
  game_objects  : ...
    [00] obj=0x... managed=0x... tag=... pool=0x... comps=... name="..."

[MSID]
  status        : OK (12 ms)
  slot_va       : 0x...
  slot_rva      : 0x...
  scan_best_obj : ...
  set_ptr       : 0x...
  entries_base  : 0x...
  capacity      : ...
  count         : ...
  entry sample  : ...
    [0] hash=0x... id=... object=0x... managed=0x... name="..."
```

- `slot_rva` 是相对 `UnityPlayer.dll` 基址的偏移；同一个游戏版本可以当作
  稳定偏移使用。
- `runtime`：加载了 `GameAssembly.dll` 时显示 `IL2CPP`，否则显示 `Mono`。
- MSID 扫描先搜索 GOM 槽附近（`± 0x1F40`），找不到时再回退到整段扫描。
- `bucket sample` 中 `mask=0xFFFFFFFF` 表示空桶，属于正常现象。
- `managed=0` 表示该 native 对象暂时没有托管包装，不代表结构错误。

## 注意事项 / 限制

- 仅支持 Windows x64，面向 Unity 2020-2023 时期的布局（GOM 偏移和 MSID
  条目布局见 `src/ScanCore.cpp`）。
- 盲扫 GOM 时先做开销较小的 bucket 校验，再做有上限的双向链表校验，
  因此不依赖 er2 的优化指针链扫描也能保持可用速度。
- 不同 Unity 版本的偏移可能变化。如果扫描失败，请把 `src/ScanCore.cpp`
  中的常量与目标版本对照。
- 如果游戏还没有加载任何 GameObject，GOM 候选校验会失败；请进入场景后
  再注入。
- 仅用于你有权分析的游戏。注入行为可能被反作弊系统检测。
