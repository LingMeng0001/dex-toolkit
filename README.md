# DEX Toolkit

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)]()
[![Dependencies](https://img.shields.io/badge/Dependencies-none-green.svg)]()

纯 Python 实现的 Android DEX 文件分析工具集。零第三方依赖，不调用 apktool / baksmali / dex2jar。

---

## 一、自行实现解析器的原因

| 现有工具 | 局限 |
|---|---|
| `apktool` | 依赖 Java 运行时，移动端资源占用较高 |
| `baksmali` | 依赖 Java 运行时，反编译耗时较长 |
| `dex2jar` | 需配合 jd-gui 才能查看结果 |
| `jadx` | 功能完整但体积较大，启动较慢 |

自行实现的特点：

| 特点 | 说明 |
|---|---|
| 零依赖 | 仅需 Python 3，`struct` 为标准库 |
| 按需读取 | 只解析目标区段，不生成中间文件 |
| 易于扩展 | 增加字段解析仅需修改少量代码 |
| 可在移动端运行 | Termux 环境安装 Python 即可使用 |

---

## 二、DEX 文件结构

DEX 是 Android 的字节码容器格式，所有数据通过偏移量索引：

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
│  ├ string_data          │
│  ├ type_list            │
│  └ class_data           │
└─────────────────────────┘
```

所有索引均为 `uint32` 偏移量，从文件起始位置计算。

读取一个方法名的完整路径为：

```
method_id 的 name_idx
    → string_ids[name_idx] 获得字符串偏移
    → 跳转至该偏移
    → 读取 ULEB128 长度
    → 读取 N 字节
    → 得到方法名字符串
```

该流程即 `dexscan.py` 的核心实现。

---

## 三、工具列表

### 3.1 `dexscan.py`：核心解析器（8 KB）

其余脚本均导入此模块，提供可复用的 `Dex` 类。

| 能力 | 说明 |
|---|---|
| 读取 header | magic / checksum / 各 id 表大小 |
| 列出类 | 全部类名（`Lcom/foo/Bar;` 格式） |
| 列出方法 | 方法名与所属类 |
| 搜索字符串 | 按子串匹配 string pool |
| 查询引用 | 定位某字符串被哪些类引用 |

用法：

```sh
python3 dexscan.py app.dex                  # 概览
python3 dexscan.py app.dex --classes        # 列出所有类
python3 dexscan.py app.dex --methods        # 列出所有方法
python3 dexscan.py app.dex --find "login"   # 搜索字符串
```

核心实现：

```python
def u32(b, o):
    return struct.unpack_from('<I', b, o)[0]

def u16(b, o):
    return struct.unpack_from('<H', b, o)[0]

def uleb128(b, o):
    """DEX 中所有变长整数均使用 ULEB128 编码"""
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

ULEB128 是 DEX 中使用频率最高的编码方式：字符串长度、指令操作数、字段数量均采用该编码。该函数是理解 DEX 格式的关键。

### 3.2 `alldex.py`：多 DEX 检索

现代 APK 通常包含多个 DEX（`classes.dex`、`classes2.dex`、`classes3.dex` 等），单个 DEX 检索不到目标时需遍历全部。

```sh
python3 alldex.py app.apk "Lcom/example/Target;" /tmp/out
```

执行流程：

```
解压 APK → 找出所有 *.dex → 逐个解析 → 匹配目标 → 输出所在文件
```

### 3.3 `mdump.py`：方法字节码导出

将指定方法的 Dalvik 指令反汇编输出。

```sh
python3 mdump.py app.dex "com/example/App" "isVip"
```

输出示例：

```
method: com/example/App;->isVip()Z
  regs: 2  ins: 1  outs: 0
  0000: const/4 v0, #int 0
  0001: return v0
```

指令解码的实现要点：Dalvik 指令以 16 位为单位对齐，每条指令的首个 16 位字包含操作码与参数：

```python
# 不同指令的位分布不同，需按格式区分
opcode = word & 0xFF          # 或 (word >> 8) & 0xFF
```

不同 opcode 的指令长度不同（1 至 5 个 16 位字），需维护格式表：

| 格式 | 长度（16 位字） |
|---|---|
| 10x | 1 |
| 12x | 1 |
| 11n | 1 |
| 22x | 2 |
| 32x | 3 |
| 35c | 3 |
| 3rc | 3 |

本项目实现基础解码：可识别常见指令及其长度，不保证覆盖全部 opcode 的语义翻译。

### 3.4 `dexdiff.py`：DEX 差异对比

```sh
python3 dexdiff.py old.dex new.dex
```

输出：

```
新增的类:   +12
删除的类:   -3
新增的字符串: +450
删除的字符串: -88
```

用于版本对比、验证补丁是否生效、观察混淆前后变化。

### 3.5 `methodscan.py`：方法名模式扫描

```sh
python3 methodscan.py app.apk "is[A-Z]"
```

与 `alldex.py` 的区别：

| 工具 | 匹配对象 |
|---|---|
| `alldex.py` | 类名精确匹配 |
| `methodscan.py` | 方法名正则匹配 |

使用正则表达式可一次性匹配 `isVip`、`isPro`、`isPremium`、`isPaid` 等同类命名的方法。

---

## 四、使用方式

### 4.1 依赖

```sh
python3 --version    # 3.8+
```

无第三方依赖。`struct`、`zipfile`、`sys`、`os`、`re` 均为标准库。

### 4.2 从 APK 提取 DEX

```sh
unzip app.apk "*.dex" -d /tmp/dex
ls /tmp/dex    # classes.dex classes2.dex ...
```

`alldex.py` 与 `methodscan.py` 内置解压逻辑，可直接传入 APK。

### 4.3 典型流程

```sh
# ① 查看整体规模
python3 dexscan.py classes.dex

# ② 按关键词定位
python3 dexscan.py classes.dex --find "vip"

# ③ 查看目标类的方法列表
python3 dexscan.py classes.dex --methods | grep "VipHelper"

# ④ 导出目标方法的字节码
python3 mdump.py classes.dex "com/example/VipHelper" "check"

# ⑤ 单个 DEX 未命中时，遍历整个 APK
python3 alldex.py app.apk "Lcom/example/VipHelper;"
```

---

## 五、能力范围

### 支持

| 能力 | 说明 |
|---|---|
| 静态分析 | 读取类名、方法名、字符串池 |
| 目标定位 | 按关键字检索相关类 |
| 反汇编 | 查看方法指令流 |
| 版本对比 | 两个 DEX 的结构差异 |
| 规模统计 | 各表大小、类数量 |

### 不支持

| 项 | 原因 |
|---|---|
| 修改 APK | 本工具集仅做分析，不含任何修改功能 |
| 反编译为 Java | 需完整的控制流分析与类型推导，实现量高出一个数量级 |
| 解析 AndroidManifest | 该文件为 AXML 格式，需独立解析器 |
| 处理加固 APK | 加固后的 DEX 为加密状态，静态方式无法读取 |
| 完整反汇编 | 仅实现基础解码，未覆盖全部 opcode |

---

## 六、关于修改能力的说明

本仓库不包含任何 APK 修改类脚本。

原始工具集中曾包含 `patch_vip.py`、`patch_wm.py`、`rebuild_apk*.py` 等脚本，已全部移除：

| 原因 | 说明 |
|---|---|
| 违反应用开发者协议 | 修改他人应用属明确侵权行为 |
| 存在法律风险 | 破坏技术措施在多数司法辖区具有明确法律风险 |
| 与开源社区准则冲突 | 此类工具会在 GitHub 被 DMCA 下架 |
| 分析能力已足够 | 理解应用实现只需读取，无需修改 |

替代做法：

| 需求 | 建议方式 |
|---|---|
| 学习字节码 | 编写并反编译自有的测试应用 |
| 安全研究 | 在获得授权的靶场或 CTF 环境中进行 |
| 应用兼容性 | 联系开发者获取源码或提交 Issue |

---

## 七、文件说明

| 文件 | 大小 | 作用 |
|---|---:|---|
| `dexscan.py` | 8.0 KB | 核心解析器（Dex 类） |
| `mdump.py` | 7.2 KB | 方法字节码导出 |
| `alldex.py` | 1.9 KB | 多 DEX 类名检索 |
| `dexdiff.py` | 1.2 KB | DEX 结构差异对比 |
| `methodscan.py` | 1.5 KB | 方法名正则扫描 |

总计约 20 KB，全部零依赖。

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
