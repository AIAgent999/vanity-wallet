# vanity-wallet — EVM 靓号钱包生成器

批量生成 EVM 钱包，筛出地址好看的（指定开头 / 结尾 / 包含字符）留下来自己用。
生成的一个地址在 Ethereum、BSC、Base、Polygon 等所有 EVM 链上通用。

## 安装

```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

## 用法

```bash
# 地址以 88888 开头
./venv/bin/python vanity.py --prefix 88888

# 地址以 888 结尾，连续找 3 个
./venv/bin/python vanity.py --suffix 888 --count 3

# 开头 666 + 结尾 888
./venv/bin/python vanity.py --prefix 666 --suffix 888

# 地址中间包含 5201314
./venv/bin/python vanity.py --contains 5201314

# 助记词模式：生成 12 词助记词钱包（BIP39，派生路径 m/44'/60'/0'/0/0，
# 与 MetaMask 默认第一个账户一致，导入助记词即可看到该地址）
./venv/bin/python vanity.py --mnemonic --prefix 8888
```

助记词模式每个候选都要做一遍种子派生，速度约为普通模式的 1/20，只建议筛 4 位及以下图案。

## 批量生成

不需要图案、只想批量要一批钱包时用 `--bulk`：生成的**每一个**钱包（地址 + 私钥，助记词模式再加助记词和派生路径）都会写入输出文件，每个钱包用独立随机数生成：

```bash
# 批量生成 1000 个私钥钱包（约 1 秒）
./venv/bin/python vanity.py --bulk 1000 --out bulk.txt

# 批量生成 100 个助记词钱包
./venv/bin/python vanity.py --bulk 100 --mnemonic --out bulk_mnemonic.txt
```

注意：靓号模式下只有命中的钱包会被记录，没命中的不留记录；要全量留底就用 `--bulk`。

## 查余额

```bash
# 生成时顺带查：命中钱包后自动查询并把余额一起存进 found.txt
./venv/bin/python vanity.py --prefix 88888 --balance

# 单独查任意地址在 BSC / Ethereum / Base / Polygon 上的原生币余额
./venv/bin/python vanity.py --check 0x你的地址

# 批量查自己的一批地址：文件里一行一个地址（# 开头是注释，空行和无效行自动跳过）
./venv/bin/python vanity.py --check-file my_wallets.txt
```

只查各链的原生币（BNB / ETH / POL，走公开 RPC 的 eth_getBalance）；某个链查不到会显示 query failed，不影响生成和保存。代币（ERC-20）余额不在此功能范围内，可用 Debank 等工具按地址查看。

命中的钱包会追加写入 `found.txt`（地址 + 私钥），文件权限自动设为 600。

## 难度参考

地址是 16 进制（0-9、a-f），每多指定一位，平均耗时 ×16：

| 指定位数 | 平均尝试次数 |
|---|---|
| 4 | ~6.5 万 |
| 5 | ~100 万 |
| 6 | ~1700 万 |
| 7 | ~2.7 亿 |

普通电脑大约每秒试 1 万个上下：5 位约 2 分钟，6 位约半小时，7 位要大半天。

## 安全须知

- `found.txt` 里有私钥，**谁拿到文件谁就拥有钱包**，不要上传、不要分享、不要提交到任何仓库（.gitignore 已默认排除它）。
- 生成的钱包先小额试用，确认私钥导入无误后再放大额资金。
- 本工具只在本地生成随机密钥，不联网，不上传任何数据。

## 原理

随机起点 → 逐个递增私钥 → secp256k1 公钥 → Keccak-256 取后 20 字节得地址 → 匹配图案。
启动时用私钥 1 的已知地址做自检，算法有误会直接报错。
