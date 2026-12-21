# FolderProbe

实验性 LSPosed（libxposed API 102）模块：不依赖米客库，直接用原生代码 patch 桌面 Flutter 镜像
（libapp.so）的文件夹布局。仅用于测试，作用域 `com.miui.home`。

- `native/folder_probe.cpp`：`native_init` 返回库加载回调，在 `libapp.so` 加载时：
  1. 从 launcher APK 的 `.gnu_debugdata`（XZ）解析符号表，找到 `GridController.folderGridViewCol`；
  2. 校验 `+0x6c` 原指令 `0x91001800`（add x0, x0, #6），替换为 `movz x0, #(2*columns)`；
  3. 大量 logcat 日志（tag `FolderProbe`）：phdr、zip、elf、符号、指令字、patch 结果。
- 配置（系统属性，无需重编译）：
  - `debug.folderprobe.enable`（默认 1）
  - `debug.folderprobe.columns`（3–6，默认 4）
- 用法：`setprop debug.folderprobe.columns 5` → 重启桌面 → 打开文件夹验证。
