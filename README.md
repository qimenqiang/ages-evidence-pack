# AGES — 离线可核验的审计证据包（v1.0）

> 一个 exe，不联网，3 秒验出报告有没有被改过。
> 出品：林强（东莞）· 商务/合作/提问请直接开 Issues

## 这是什么

把一份报告（或整套交付材料）封成一个「证据包」，任何拿到包的人**不联网、不信任出具方**，
用一个 exe 就能自己核验：

- 材料是不是这一版（逐文件 SHA-256 哈希链）
- 谁签的（Ed25519 签名，先验签再验哈希）
- 查了哪些、哪项没查及为什么（覆盖率台账）
- 证据纪律有没有违规（custody 时间线、evidence_ref 路径、多出未引用的文件）

## 它不做什么（丑话说在前头）

- **不判断**审计/测评/测试结论对不对
- **不替代**任何审计程序、测评活动或法律责任
- 不担保监管认可

它只回答一件事：**交出去的是哪一份、有没有被动过。**

## 退出码（冻结，不得改）

| code | 语义 |
|:---:|---|
| 0 | 全过（没被改过） |
| 1 | 结构不完整 / 路径违规 |
| 2 | 哈希链断（被改过 / 多出或少了文件） |
| 3 | 签名无效 |
| 4 | 证据纪律违规 |
| 5 | 覆盖缺口 |

## 快速开始

```bash
# 1) 编译核验器（需要 Go 1.23+）
go build -o verify-cli.exe .

# 2) 造包：adapt（把 harness 输出接进包） → build（回填 + Ed25519 签名）
pip install cryptography
python pack-tool.py adapt <harness-output.json> <pack-dir> sha256:<snapshot> semgrep harnesses/semgrep.json
python pack-tool.py build <pack-dir> <ed25519-private-hex>

# 3) 核验（断网也能跑）
./verify-cli.exe --json <pack-dir>   ; echo $?     # 0 = 全过
```

## 文件

| 文件 | 说明 |
|---|---|
| `main.go` | 核验器（verify-cli）主程序 |
| `pack-tool.py` | 造包工具：`adapt` / `build` |
| `go.mod` | 模块声明 |
| `LICENSE` | MIT |

## 联系

- 问题、建议、商务合作：直接开 Issues
- 说明：本仓库是 v1.0 基线版，后续迭代在内部继续，稳定后再更新
