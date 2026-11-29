# DEX Toolkit

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)]()
[![Dependencies](https://img.shields.io/badge/Dependencies-none-green.svg)]()

纯 Python 实现的 Android DEX 文件分析工具集。**零第三方依赖，不调用 apktool / baksmali / dex2jar。**

---

## 一、为什么手写一个 DEX 解析器

现成工具很多，为什么还要自己写？

| 现成工具 | 问题 |
|---|---|
| `apktool` | 依赖 Java 运行时，手机上跑很重 |
| `baksmali` | 同上，且反编译耗时 |
| `dex2jar` | 需要再配 jd-gui 才能看 |
| `jadx` | 功能强但体积大，启动慢 |

**手写的优势：**

| 优势 | 说明 |
|---|---|
| **零依赖** | 只要 Python 3，`struct` 是标准库 |
| **可精确控制** | 只读你需要的那一段，不生成中间文件 |
| **改起来自由** | 想加个字段解析，改几行就行 |
| **可跑在手机端** | Termux 装个 python 就能用 |

---

## 二、DEX 文件结构速览

DEX 是 Android 的字节码容器格式，所有数据靠**偏移量**索引：

```
┌─────────────────────────┐
│ header (0x70 字节)       │
│  ├ magic "dex\n035\0"   │
│  ├ string_ids_size/off  │──┐
│  ├ type_ids_size/off    │──┼─┐
│  ├ proto_ids_size/off   │──┼─┼─┐
│  ├ field_ids_size/off   │──┼─┼─┼─┐
│  ├ method_ids_size/off  │──┼─┼─┼─┼─┐
│  └ class_defs_size/off  │──┼─┼─┼─┼─┼─┐
├─────────────────────────┤  │ │ │ │ │ │
│ string_ids[]  (4B 偏移)  │◄─┘ │ │ │ │ │
│ type_ids[]    (4B idx)  │◄───┘ │ │ │ │
│ proto_ids[]   (12B)     │◄─────┘ │ │ │
│ field_ids[]   (8B)      │◄───────┘ │ │
│ method_ids[]  (8B)      │◄─────────┘ │
│ class_defs[]  (32B)     │◄───────────┘
├─────────────────────────┤
│ data 区                 │
│  ├ string_data  ("\x02hi")  ← 带 ULEB128 长度前缀
│  ├ type_list
│  └ class_data
└─────────────────────────┘
```

**关键点：所有索引都是 `uint32` 偏移，从文件头算起。**

所以读一个方法名，路径是：

```
method_id 的 name_idx
    → string_ids[name_idx] 拿到字符串偏移
    → 跳到该偏移
    → 读 ULEB128 长度
    → 读 N 字节
    → 得到方法名字符串
```

**这正是 `dexscan.py` 干的事。**

---

## 三、五个工具

### 3.1 `dexscan.py` —— 核心解析器（8 KB）

**所有其他脚本都 import 它。** 它是一个可复用的 `Dex` 类。

| 能力 | 说明 |
|---|---|
| 读 header | magic / checksum / 各 id 表大小 |
| 列 classes | 全部类名（`Lcom/foo/Bar;` 格式） |
| 列 methods | 方法名 + 所属类 |
| 搜字符串 | 按子串匹配 string pool |
| 查引用 | 找某个字符串被哪些类引用 |

**用法：**

```sh
python3 dexscan.py app.dex                  # 概览
python3 dexscan.py app.dex --classes        # 列出所有类
python3 dexscan.py app.dex --methods        # 列出所有方法
python3 dexscan.py app.dex --find "login"   # 搜索字符串
```

**核心实现片段：**

```python
def u32(b, o):
    return struct.unpack_from('<I', b, o)[0]

def u16(b, o):
    return struct.unpack_from('<H', b, o)[0]

def uleb128(b, o):
    """DEX 里所有变长整数都用 ULEB128 编码"""
    result = 0
    shift = 0
    while True:
        byte = b[o]
        result |= (byte & 0x7f) << shift
        o += 1
        if not (byte & 0x80):
            break
        shift += 7
    return result, o
```

> 💡 **ULEB128 是 DEX 里最常见的编码**——字符串长度、指令操作数、字段数量都用它。理解这一个函数，DEX 就读懂一半了。

### 3.2 `alldex.py` —— 多 DEX 检索

现代 APK 往往是**多 DEX**（`classes.dex`、`classes2.dex`、`classes3.dex`……），单个 DEX 查不到就得全查。

```sh
python3 alldex.py app.apk "Lcom/example/Target;" /tmp/out
```

**做的事：**

```
解压 APK → 找出所有 *.dex → 逐个解析 → 匹配目标 → 输出所在文件
```

### 3.3 `mdump.py` —— 方法字节码导出

**这是最硬核的一个。** 它能把某个方法的 Dalvik 指令反汇编出来。

```sh
python3 mdump.py app.dex "com/example/App" "isVip"
```

**输出示例：**

```
method: com/example/App;->isVip()Z
  regs: 2  ins: 1  outs: 0
  0000: const/4 v0, #int 0
  0001: return v0
```

**实现的关键——指令表解码：**

Dalvik 指令是 16 位对齐的，每条指令第一个 16 位字包含：

```python
# 高 8 位 = 操作码，低 8 位 = 参数（不同指令含义不同）
opcode = word & 0xFF          # 或 (word >> 8) & 0xFF，视格式而定
```

不同 opcode 的指令长度不同（1~5 个 16 位字），所以要维护一张**格式表**：

| 格式 | 长度（16 位字） |
|---|---|
| 10x | 1 |
| 12x | 1 |
| 11n | 1 |
| 22x | 2 |
| 32x | 3 |
| 35c | 3 |
| 3rc | 3 |

**本项目实现的是「基础解码」**——能认出常见指令和长度，但不保证所有 opcode 都有语义翻译。

### 3.4 `dexdiff.py` —— DEX 差异对比

```sh
python3 dexdiff.py old.dex new.dex
```

**输出：**

```
新增的类:   +12
删除的类:   -3
新增的字符串: +450
删除的字符串: -88
```

**用途：** 版本对比、检测补丁是否真的生效、观察混淆后变化。

### 3.5 `methodscan.py` —— 方法名模式扫描

```sh
python3 methodscan.py app.apk "is[A-Z]"
```

**和 `alldex.py` 的区别：**

| 工具 | 匹配对象 |
|---|---|
| `alldex.py` | **类名**精确匹配 |
| `methodscan.py` | **方法名**正则匹配 |

用正则能一次捞出 `isVip`、`isPro`、`isPremium`、`isPaid` 这一族方法。

---

## 四、使用方式

### 4.1 依赖

```sh
python3 --version    # 3.8+
```

**没有第三方包。** `struct`、`zipfile`、`sys`、`os`、`re` 全是标准库。

### 4.2 从 APK 里提取 DEX

```sh
unzip app.apk "*.dex" -d /tmp/dex
ls /tmp/dex    # classes.dex classes2.dex ...
```

或者直接用 `alldex.py` / `methodscan.py`，它们内置了解压逻辑。

### 4.3 典型流程

```sh
# ① 先看整体规模
python3 dexscan.py classes.dex

# ② 搜关键词定位
python3 dexscan.py classes.dex --find "vip"

# ③ 找到目标类，看它有哪些方法
python3 dexscan.py classes.dex --methods | grep "VipHelper"

# ④ 导出目标方法的字节码
python3 mdump.py classes.dex "com/example/VipHelper" "check"

# ⑤ 如果单个 DEX 里没有，全 APK 扫
python3 alldex.py app.apk "Lcom/example/VipHelper;"
```

---

## 五、能做什么 / 不能做什么

### ✅ 能

| 能力 | 说明 |
|---|---|
| 静态分析 | 读类名、方法名、字符串池 |
| 定位目标 | 按关键字快速找到相关类 |
| 反汇编 | 查看方法指令流 |
| 版本对比 | 两个 DEX 的结构差异 |
| 大小统计 | 各表规模、类数量 |

### ❌ 不能

| 不能 | 原因 |
|---|---|
| 修改 APK | **本工具集只做分析，不含任何修改功能** |
| 反编译成 Java | 那需要完整的控制流分析 + 类型推导，工程量大几个数量级 |
| 解析 AndroidManifest | 那是 AXML 格式，另一套解析器 |
| 处理有壳的 APK | 加固后的 DEX 是加密的，静态读不到 |
| 完整反汇编 | 本项目只做基础解码，不覆盖全部 opcode |

---

## 六、关于「修改」的说明

**本仓库不包含任何 APK 修改类脚本。**

原始工具集中曾有 `patch_vip.py` / `patch_wm.py` / `rebuild_apk*.py` 等脚本，**已全部移除**：

| 原因 | 说明 |
|---|---|
| 违反应用开发者协议 | 修改他人应用属明确侵权行为 |
| 可能违反法律 | 破坏技术措施在很多司法辖区有明确法律风险 |
| 与开源社区准则冲突 | 此类工具会在 GitHub 被 DMCA 下架 |
| 分析能力已足够 | 想理解某个应用的实现，读就够，不需要改 |

**如果你需要做**：

| 需求 | 正确做法 |
|---|---|
| 学习字节码 | 写自己的测试 App，反编译自己写的 |
| 安全研究 | 在有授权的靶场 / CTF 环境做 |
| 应用兼容性 | 找开发者要源码或提 Issue |

---

## 七、文件说明

| 文件 | 大小 | 作用 |
|---|---:|---|
| `dexscan.py` | 8.0 KB | 核心解析器（Dex 类） |
| `mdump.py` | 7.2 KB | 方法字节码导出 |
| `alldex.py` | 1.9 KB | 多 DEX 类名检索 |
| `dexdiff.py` | 1.2 KB | DEX 结构差异对比 |
| `methodscan.py` | 1.5 KB | 方法名正则扫描 |

**总计约 20 KB，全部零依赖。**

---

## 八、许可

[MIT](LICENSE) © 2026 LM

---

## 相关项目

| 项目 | 说明 |
|---|---|
| [android-memory-recycle](https://github.com/LingMeng0001/android-memory-recycle) | 内存回收模块（KernelSU LKM） |
| [android-device-spoof](https://github.com/LingMeng0001/android-device-spoof) | 机型伪装模块（KernelSU LKM） |
| [android-spoof-restore](https://github.com/LingMeng0001/android-spoof-restore) | 伪装备份与还原工具 |
| [android-login-snapshot](https://github.com/LingMeng0001/android-login-snapshot) | App 登录态快照 |
| [android-remote-actions](https://github.com/LingMeng0001/android-remote-actions) | 服务端下发指令框架 |
| [dex-toolkit](https://github.com/LingMeng0001/dex-toolkit) | DEX 静态分析工具集 |
