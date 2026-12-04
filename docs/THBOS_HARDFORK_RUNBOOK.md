# THBOS Hardfork Runbook

> แยก chain ที่กำลังรันออกเป็น chain ใหม่ ที่มีข้อมูลเก่ามาทุก block แต่เป็น validator ชุดใหม่
>
> อัปเดตล่าสุด **2026-12-04** · ทำจริงและได้ผลบน **ThaiFi TESTNET chain 7** (hardfork จาก chain 17) · โค้ดอยู่บน branch **`thbos-tc01`** ของ `ThaiFi/thbos` (commit `5c00c554e7` ขึ้นไป) · เอกสารนี้ยืนเดี่ยวได้ ส่วนที่เกี่ยวกับ fleet mainnet อยู่ใน `THBOS_HANDOFF.md`

---

## 1. ใช้เมื่อไหร่

เมื่อต้องการ chain ที่ทำงานด้วย thbos และมี state ของ chain เดิมมาทั้งหมดถึงจุด fork แต่**เป็นคนละ chain** (chainId ใหม่) และ**ใช้ validator ชุดใหม่** เช่น

- เปิด testnet บน state ของ mainnet
- ทดสอบ upgrade หรือธุรกรรมบน state จริงโดยไม่กระทบ chain หลัก
- กู้ chain ที่ validator key หายหรือใช้ไม่ได้ (เหลือแค่ public snapshot)

ของที่ต้องมี: **snapshot ของ chain ต้นทาง** และ **key ของ validator ชุดใหม่**

---

## 2. หลักการ

1. **snapshot ของ chain ต้นทาง** ให้ข้อมูลทุก block ถึง height ที่ fork (ของ chain 7 คือ 29,989,487)
2. **genesis.json ชุดเดิม แก้ `chainId`** เป็นของ chain ใหม่ ค่าใน `config` ไม่ถูก hash เข้า genesis hash จึงใช้ datadir เดิมต่อได้
3. **TC01** คือกลไกให้ node ข้าม committee เดิม แล้วไปใช้ committee ที่กำหนดใน genesis แทน ต่อจาก tip เดิมด้วย BFT จริง ไม่ใช่ dev mode

### ทำไมต้องมี TC01

committee ของแต่ละ epoch ถูกตอกไว้ใน `OnchainDkgOutcome` ใน `extraData` ของ block สุดท้ายของ epoch ก่อนหน้า snapshot จึงมาพร้อม committee ของ validator เดิมเสมอ ถ้าไม่มี key ที่ตรงกับ polynomial นั้น node เป็นได้แค่ verifier และรอ block จากใครสักคน

- ผลิต block ไม่ได้ และข้าม boundary ไปไม่ได้
- การ rotate key แบบปกติ (`addValidator` แล้วรอ boundary) ใช้ไม่ได้ เพราะต้องให้ chain เดินก่อน แต่ chain ก็หยุดอยู่แล้ว

### บทเรียนสำคัญ: validator ที่ restore จาก snapshot กลาง epoch ผลิต block ไม่ได้

แม้ key/share จะถูกต้องก็ตาม snapshot มีแค่ finalizations archive ของ marshal **ไม่มี voter journal ของ epoch ปัจจุบัน** engine ของ epoch จึงเริ่มที่ view 1 และใช้ block ที่ boundary ของ epoch เป็น parent ทั้งที่ finalized tip จริงอยู่ไกลแล้ว ผลคือ executor ทิ้งทุก proposal:

```
dropping build whose parent is stale relative to finality
  parent.height=29980799 parent_round=(1388, 0) finalized_round=(1388, 8688)
```

ใน committee ที่มี validator หลายตัว node แบบนี้กระโดดไป view ปัจจุบันเองได้ด้วย certificate ที่เพื่อนส่งมา แต่**ถ้าเป็น validator เดียวจะไม่มีใครส่งให้** node จะวน view ว่างประมาณ 1.2 วินาทีต่อ view ไปเรื่อย ๆ TC01 แก้โดยให้ engine เริ่มจาก finalized tip โดยตรง (`epoch/manager/actor.rs::tc01_floor` ผ่าน `Floor::Finalized`)

> ข้อนี้ใช้กับ DR ของ mainnet ด้วย ถ้า SOLO validator ต้อง restore จาก public snapshot อย่างเดียว chain จะหยุดแบบเดียวกัน สิ่งที่ต้อง backup สำหรับ validator จึงไม่ใช่แค่ key แต่รวม `consensus/` (journal และ finalizations archive) ปัจจุบันด้วย

---

## 3. TC01 ทำงานอย่างไร

**Genesis field 2 ตัว อยู่ top-level ของ `config`** เหมือน `thbosTime` และ `t12Time` ไม่ใช่ใต้ `config.extra_fields`

| field | ค่า | ความหมาย |
|---|---|---|
| `tc01Time` | unix timestamp, `0` = ทันที | เวลาที่ TC01 เริ่มทำงาน |
| `tc01Outcome` | hex ของ `OnchainDkgOutcome` | committee ชุดใหม่ สร้างพร้อม key/share |

**กติกา**

- outcome หรือ persisted state ที่ network identity ไม่ใช่ของ TC01 ถือว่า "ก่อน takeover" และถูกแทนด้วย TC01 outcome ของ epoch นั้น
- identity ที่เป็นของ TC01 แล้ว chain เป็นเจ้าของเองตามปกติ — แต่**ห้ามลบ field ออกจาก genesis** (เหตุผลด้านล่าง)
- ขณะ TC01 active ทุก ceremony เป็น reshare เท่านั้น (ไม่มี full DKG) เพื่อไม่ให้ identity หมุนเอง
- engine ของ epoch ที่ถูก takeover เริ่มจาก finalized tip ไม่ใช่ boundary โดย TC01 เซ็น finalization ให้ block tip เอง แล้ว view เริ่มที่ tip_view + 1

**ข้อจำกัด**

- ใช้ได้กับ **validator เดียว** เพราะการเซ็น floor ต้องมี quorum ของ TC01 อยู่ในเครื่อง
- ใช้ไม่ได้กับ chain ที่เปิด **T15** (execution จะ reject การบังคับ reshare ที่ boundary) chain 17 และ 7 เปิดถึง T13
- follow mode (follower) รองรับในโค้ด แต่ยังไม่ได้ทดสอบจริง
- **ห้ามใช้กับ mainnet chain 17** ต้องแยกจาก deploy line `thbos-vX.Y.Z` เสมอ

**ทำไมห้ามลบ field ออกจาก genesis (สำคัญ)**

`tc01Time`/`tc01Outcome` ต้องอยู่ใน genesis **ตลอดชั่วชีวิตของ datadir ที่ fork จาก snapshot** ลบออก (หรือลบตัวเดียว — code ต้องเห็นครบ 2 field จึงถือว่า active) แล้ว restart node จะ start ไม่ขึ้นอีก:

1. marshal init ลงทะเบียน committee จาก outcome ใน header ของ boundary ก่อน fork (block 29,980,799 ของ chain 7) — header นี้ตอก committee ของ chain ต้นทางไว้ถาวรใน finalizations archive (immutable ไม่ prune ตาม height จึงถูกอ่านทุกครั้งที่ start) และ verify ผ่าน เพราะ floor cert ก็เซ็นด้วย committee นั้น
2. dkg manager ตามมาลงทะเบียน committee จาก persisted state/tip ซึ่งเป็น TC01 → `SchemeProvider::register` เจอ identity ต่างกันใน epoch เดียวกัน → panic `network identity mismatch in epoch …` → docker crash loop

binary vanilla จึงใช้กับ datadir นี้ไม่ได้อีกเลย มีแต่ code path ของ TC01 ที่บอกได้ว่า "floor เก่ายอมรับ แต่ committee เป็น TC01" ทางเดียวที่หลุดจากเงื่อนไขนี้คือ seed datadir ใหม่ (ไม่จำเป็น) ในทางปฏิบัติ: จัดการ genesis ที่มี field เป็นของคู่กับ datadir และ**ห้าม**เอา backup `genesis.json.pre-tc01` (ตัวก่อนใส่ field) กลับมาใช้

**โค้ดที่แก้ใน `crates/consensus`** (4 commit: `3e8c148600` → `7ab9a85e19` → `cafa2f1547` → `5c00c554e7`)

| ไฟล์ | ทำอะไร |
|---|---|
| `tc01.rs` (ใหม่) | กติกาของ TC01 ทั้งหมด |
| `epoch/scheme_provider.rs` | พา TC01 ไปให้ทุก actor เห็นตรงกัน |
| `dkg/manager/actor/mod.rs` | `heal`: state เดิมที่ผูกกับ committee เดิมถือว่า stale แล้ว re-init, `establish_initial_state`: แทน outcome |
| `startup.rs` | ยอมรับ tip ที่ committee เดิมเซ็น และไม่ลงทะเบียน identity เดิม |
| `alias.rs` | `register_scheme`: ยืนยัน finalized floor ได้ทั้ง 2 committee |
| `epoch/manager/actor.rs` | `tc01_floor`: เริ่ม epoch จาก finalized tip |
| `consensus/application/parent_state.rs` | บังคับ reshare |
| `finalization_verifier/mod.rs`, `follow/engine.rs` | follow mode |
| `peer_manager/actor.rs`, `peer_manager/mod.rs` | committee ที่ยังไม่อยู่ใน registry ใช้ placeholder address แทน panic (ที่อยู่จริงมาพร้อม handover) |

---

## 4. ขั้นตอน

ตัวอย่างจาก testnet chain 7 เครื่อง `65.21.110.118` (arm64) ที่ `/data/thaifi-testnet/`

### 4.1 สิ่งที่ต้องมี

- branch `thbos-tc01` → build image (§4.2)
- snapshot manifest ของ chain ต้นทาง: `https://snapshots.thaifi.com/snapshots/current/manifest.json`
- genesis.json ของ chain ต้นทาง (ของ fleet)
- mnemonic ใหม่สำหรับ validator ชุดใหม่: `cast wallet new-mnemonic --words 24` → เก็บที่ `~/.thaifi/tc01-genesis-mnemonic.txt` (chmod 600 ห้าม commit)

### 4.2 Build image

ใช้ Dockerfile เดิม (`/data/thbos-build/Dockerfile.thbos` บน build machine) แต่ context เป็น branch `thbos-tc01` และ tag แยกจาก deploy line

```bash
# บน Mac ใน clone thbos
cd /Users/dome/project/tempo/tempo
SHA=$(git rev-parse thbos-tc01)
git archive --format=tar thbos-tc01 | gzip > /tmp/thbos-tc01.tar.gz
scp /tmp/thbos-tc01.tar.gz root@<build-machine>:/data/thbos-build/

# บน build machine (แตกใน dir ใหม่เสมอ ห้ามทับ dir เดิม)
cd /data/thbos-build && mkdir src-tc01-$SHA && tar -xzf thbos-tc01.tar.gz -C src-tc01-$SHA
docker build -f Dockerfile.thbos --build-arg VERGEN_GIT_SHA=$SHA \
  -t ghcr.io/thaifi/thbos:thbos-v1.19.2-tc01-arm64 src-tc01-$SHA
docker run --rm --entrypoint /usr/local/bin/tempo \
  ghcr.io/thaifi/thbos:thbos-v1.19.2-tc01-arm64 --version
```

ใช้เวลา 13–16 นาทีบน .118 เก็บ image ไว้ในเครื่องเท่านั้น **ไม่ push ขึ้น ghcr**

### 4.3 Seed datadir จาก snapshot

รันใน container ที่ mount genesis กับ datadir (`-v $PWD/config/genesis.json:/config/genesis.json:ro -v $PWD/data:/data`)

```bash
tempo download -y --with-txs --with-senders \
  --chain /config/genesis.json --datadir /data \
  --manifest-url https://snapshots.thaifi.com/snapshots/current/manifest.json
```

- `--with-txs --with-senders` จำเป็นสำหรับ node ที่เป็น validator ถ้าไม่มีจะ crash-loop ตอนเขียน block แรกด้วย `UnexpectedStaticFileBlockNumber(TransactionSenders…)`
- ห้าม seed ช่วง 16:45–17:10 UTC (cron snapshot เปลี่ยน stamp กลางทาง ได้ `consensus archive checksum mismatch`)
- หลัง seed ตรวจ `reth.toml` ถ้ามี `[prune.segments]` ให้ลบ
- error ท้าย seed `move_consensus_directory … File exists` ไม่กระทบ
- genesis ต้องอยู่ที่ `./config/genesis.json` เพราะ compose mount `./config:/config:ro`

### 4.4 สร้าง committee ชุดใหม่

`generate-genesis` ให้ผล 2 อย่างที่ต้องจับคู่กัน: `extraData` ของ genesis (= `tc01Outcome`) และ `signing.key` + `signing.share`

```bash
# บน Mac ใน clone thbos ที่ branch thbos-tc01
cargo run -p tempo-xtask -- generate-genesis -o /tmp/tc01-gen \
  -c 7 -a 2 \
  --mnemonic-file ~/.thaifi/tc01-genesis-mnemonic.txt \
  --validators 65.21.110.118:3015 \
  --validator-admin 0x5266Dfa5ae013674f8FdC832b7c601B838D94eE6 \
  --epoch-length 21600
```

| flag | ความหมาย |
|---|---|
| `-c` | chainId ของ chain ใหม่ (ต้องตรงกับใน genesis จริง) |
| `-a` | จำนวน account ที่ generate (ค่า default 50,000 ใช้ 2 ให้เร็ว) |
| `--validators` | `<ip>:<port>` ที่ peer อื่นใช้ติดต่อ validator (ต้องตรงกับ `--consensus.listen-address` ใน compose) |
| `--epoch-length` | ต้องเท่ากับ `epochLength` ใน genesis ของ chain จริง (21,600) |

ผลลัพธ์: `/tmp/tc01-gen/genesis.json` และ `/tmp/tc01-gen/<ip:port>/signing.key` + `signing.share`

path ที่มี `:` ส่งด้วย scp ไม่ได้ (scp ตีความ `:` เป็นตัวแบ่ง host) ให้ copy ไปเป็นชื่อแบนก่อน เช่น `/tmp/signing.key` แล้วค่อย scp

### 4.5 genesis.json ของ chain ใหม่

**อย่าเอา genesis ที่ generate ขึ้นมาใช้เป็น chain spec ของ node** alloc ของมันต่างจากของจริง จะเป็นคนละ genesis hash กับ datadir ให้เอา genesis **ของ chain ต้นทาง** มาแก้ แก้ทั้ง 2 ก๊อปปี้ (`config/genesis.json` ที่ mount และ `genesis.json` บนสุด)

- `config.chainId` เป็น chainId ของ chain ใหม่
- `config.tc01Time` = `0`
- `config.tc01Outcome` = `extraData` ของ genesis ที่ generate ใน §4.4

```bash
python3 - <<'PY'
import json, shutil
base = "/data/thaifi-testnet/"
outcome = json.load(open("/tmp/tc01-gen-genesis.json"))["extraData"]
p = base + "config/genesis.json"
shutil.copy(p, p + ".pre-tc01")
t = json.load(open(p))
c = t["config"]
c["tc01Time"] = 0
c["tc01Outcome"] = outcome
open(p, "w").write(json.dumps(t, indent=2) + "\n")
shutil.copy(p, base + "genesis.json")
PY
```

ตรวจว่าอ่านค่าได้จาก top-level ของ `config`:

```bash
python3 -c '
import json
for p in ("config/genesis.json", "genesis.json"):
    c = json.load(open(p))["config"]
    print(p, c["chainId"], c.get("tc01Time"), (len(c["tc01Outcome"]) - 2) // 2, "bytes")'
# ควรได้: 7 0 236 bytes
```

### 4.6 key/share และ compose

```bash
install -d -m 700 config/validator-tc01
install -m 600 /tmp/signing.key   config/validator-tc01/signing.key
install -m 600 /tmp/signing.share config/validator-tc01/signing.share
rm -f /tmp/signing.key /tmp/signing.share
```

`docker-compose.yml` (ของจริงจาก testnet chain 7):

```yaml
# ThaiFi TESTNET chain 7 — TC01 emergency validator override (testnet-only image, never for mainnet).
# genesis config carries tc01Time/tc01Outcome; signing key + share must match the TC01 outcome.
services:
  validator:
    image: ghcr.io/thaifi/thbos:thbos-v1.19.2-tc01-arm64
    container_name: thaifi-testnet-validator
    network_mode: host
    restart: unless-stopped
    logging:
      driver: json-file
      options:
        max-size: "200m"
        max-file: "3"
    volumes:
      - ./config:/config:ro
      - ./data:/data
    command:
      - node
      - --chain
      - /config/genesis.json
      - --datadir
      - /data
      - --consensus.signing-key
      - /config/validator-tc01/signing.key
      - --consensus.signing-share
      - /config/validator-tc01/signing.share
      - --consensus.listen-address
      - 0.0.0.0:3015
      - --p2p-secret-key
      - /data/discovery-secret
      - --http
      - --http.addr
      - 0.0.0.0
      - --http.port
      - "8545"
      - --ws
      - --ws.port
      - "8546"
      - --authrpc.port
      - "8551"
      - --port
      - "31303"
      - --discovery.port
      - "30303"
      - --tempo.bootnodes-endpoint
      - none
      - --consensus.target-block-time
      - 250ms
```

จุดสำคัญ: ใช้ key กับ share **คู่เดียวกับ `tc01Outcome`** และ port ของ `--consensus.listen-address` ตรงกับ `--validators` ใน §4.4 ไม่มี bootnodes และไม่มี trusted-peers เพราะ chain ใหม่ต้องไม่ติดต่อใคร

### 4.7 Start และตรวจ log

```bash
docker compose up -d --force-recreate
docker logs -f thaifi-testnet-validator 2>&1 | sed "s/\x1b\[[0-9;]*m//g" | grep -E "TC01|consensus initialized|participating as|ERROR|panick"
```

start ครั้งแรกต้องเห็นตามลำดับ:

| log | ความหมาย |
|---|---|
| `TC01 validator override is active` | genesis อ่าน `tc01Time`/`tc01Outcome` ได้ |
| `TC01 recovery active; the finalized floor was certified by the replaced committee` | marshal init ยอมรับ floor เดิม แล้วลงทะเบียน TC01 แทน |
| `persisted DKG state is bound to the committee that TC01 replaces; resetting DKG initial state` | ปรากฏเฉพาะถ้า datadir เคยรันด้วย committee เดิม |
| `TC01 recovery active; overriding the on-chain DKG outcome` | ใช้ committee ของ TC01 |
| `we have a share for this epoch, participating as a signer` | key ตรงกับ outcome (ถ้าเป็น `participating as a verifier` แสดงว่า key/share ไม่ match) |
| `TC01 recovery active; starting the epoch from the finalized tip` | engine เริ่มจาก tip |
| `consensus initialized observed_view=<tip view + 1>` | ไม่ใช่ `observed_view=1` |
| `TC01 recovery active; the committee member is not in the validator config yet` (WARN) | ปกติหลังผ่าน boundary — committee ยังไม่มีชื่อใน registry จนกว่าจะ handover |

ตรวจ chain:

```bash
rpc() { curl -s -X POST -H "content-type: application/json" --data "$1" http://127.0.0.1:8545; }
rpc '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'          # 0x7
rpc '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'      # ต้องเลย height ที่ fork
```

ผลของ chain 7: 5 blocks ต่อวินาที, baseFee 237,857,380,271 (THBOS floor), block แรกของ chain ใหม่มี parentHash = block สุดท้ายของ snapshot

### 4.8 Restart test และ epoch boundary แรก

```bash
docker compose restart
```

หลัง restart ต้องเห็น `finalized tip was certified by the TC01 committee` (ไม่มีบรรทัด reset state) และ block เดินต่อภายในไม่กี่วินาที

จากนั้นรอให้ถึง **block สุดท้ายของ epoch ปัจจุบัน** (ตัวคูณของ `epochLength`) แล้วตรวจว่าเข้า epoch ถัดไปได้ (`enter{epoch=<ถัดไป>}`) และ chain ยังเดินต่อ ของ chain 7 boundary แรกคือ block 30,002,400

---

## 5. Handover เป็น on-chain governance

ขณะ TC01 active chain เดินได้เลย แต่ registry บน chain (`ValidatorConfigV2`) ยังเป็นรายชื่อ validator ของ chain เดิม ผลคือ

- peer manager จะพยายามติดต่อ validator ของ chain เดิม (แล้วโดนปฏิเสธ)
- ceremony ของ epoch ถัดไปมี players เป็น validator เดิมที่ไม่อยู่ จึงน่าจะ fail แล้วใช้ output เดิมต่อ (chain ยังเดินได้ แต่ยังไม่ได้เห็นจริง)

ขั้นตอน (ต้องใช้ Ledger ของ admin):

1. `addValidator` ด้วย public key ของ TC01 (ของ chain 7: `7b258c0812fdbd7fa17879c53bf1150d0fe7d143090508504dcb8e24716ba80e`) ingress `65.21.110.118:3015`
2. `deactivateValidator` ทุกตัวของ chain เดิมใน registry
3. รอผ่าน boundary หนึ่งงวดให้ ceremony สำเร็จด้วยชุดใหม่
4. เสร็จแล้ว chain กลับเป็น on-chain governance ล้วน แต่**ยังต้องใช้ image TC01 branch กับ field ใน genesis ต่อไป** (ดู §3 "ทำไมห้ามลบ")

รูปแบบ payload ของ `addValidator`/`deactivateValidator` อยู่ใน `ADD_VALIDATOR_RUNBOOK.md`

---

## 6. Troubleshooting

อาการจากที่เจอจริงบน testnet chain 7 และจากการอ่านโค้ด (แถวที่ระบุว่า panic หรือ failed verification มาจากโค้ด ยังไม่ได้ตั้งใจ reproduce)

| อาการ | สาเหตุ | ทางแก้ |
|---|---|---|
| ไม่มี log `TC01 validator override is active` | field อยู่ผิดที่ หรือ binary ไม่มี TC01 | ต้องอยู่ top-level ของ `config` และใช้ image จาก branch `thbos-tc01` |
| `the provided share does not match the polynomial of the on-chain DKG outcome` แล้ว node นิ่ง | key ไม่อยู่ใน committee ปัจจุบัน (ยังไม่มี TC01) | ใช้ TC01 |
| `we don't have a share for this epoch, participating as a verifier` ทั้งที่ควรเป็น signer | key/share ไม่ match กับ `tc01Outcome` | ใช้ key/share คู่เดียวกับที่ generate |
| panic `network identity mismatch … refusing to replace registered scheme` | binary รอบแรก (แก้แค่ `establish_initial_state`) | ใช้ commit `7ab9a85e19` ขึ้นไป |
| วน view ทุก 1.2 วินาที พร้อม `dropping build whose parent is stale relative to finality` | binary ไม่มี `tc01_floor` | ใช้ commit `cafa2f1547` ขึ้นไป |
| restart แล้ว `finalized tip certificate … failed verification` หรือ `finalized floor failed verification` | ใช้ image เก่าบน datadir ที่ TC01 เคยผลิต block | ใช้ image TC01 ต่อ หรือทำ handover ให้เสร็จก่อนเปลี่ยน image |
| panic `network identity mismatch in epoch …: refusing to replace registered scheme` ตอน start หลังแก้ genesis | ลบ `tc01Time`/`tc01Outcome` ออก (หรือใช้ image vanilla) บน datadir ที่ fork จาก snapshot | คืน field ใน genesis แล้วใช้ image TC01 (ดู §3 "ทำไมห้ามลบ") |
| panic `invariant: DKG peers must have an entry in the smart contract` ตอนพ้น epoch boundary | image ไม่มี peer manager placeholder (รอบ ≤3) — committee ใหม่ไม่อยู่ใน registry | ใช้ commit `5c00c554e7` ขึ้นไป หรือ handover ให้เสร็จ (addValidator committee ใหม่) |
| crash-loop `UnexpectedStaticFileBlockNumber(TransactionSenders…)` ตอนเขียน block แรก | seed แบบ minimal ไม่มี TransactionSenders | seed ใหม่ด้วย `--with-txs --with-senders` |
| `consensus archive checksum mismatch` ตอน seed | seed ช่วง snapshot กำลังหมุน | seed นอกช่วง 16:45–17:10 UTC |

---

## 7. ข้อห้าม

1. **ห้ามเชื่อม network ของ chain ใหม่กับ chain ต้นทาง** genesis hash เหมือนกันเป๊ะ (การแก้ `config` ไม่เปลี่ยน hash) จึงต้องไม่มี trusted-peers ร่วมกัน และไม่มี bootnodes
2. **ห้ามใช้ key ของ chain ต้นทางบน chain ใหม่** และห้ามเอา key ของ chain ใหม่ไปใช้กับ chain ต้นทาง
3. **ห้ามใช้ branch/image `thbos-tc01` กับ mainnet chain 17**
4. **ห้ามใช้ dev mode** testnet ต้องเป็น BFT จริงเท่านั้น ถ้าพังให้ fork ใหม่จาก snapshot
5. **ห้ามลบ `tc01Time`/`tc01Outcome` ออกจาก genesis บน datadir ที่ fork จาก snapshot** และห้ามกลับไปใช้ backup genesis ก่อนใส่ field (start ไม่ขึ้น — ดู §3)
6. RPC `--http.addr 0.0.0.0` เปิดสาธารณะ ถ้าไม่ต้องการให้ปิดหรือจำกัดด้วย firewall

---

## 8. สถานะของ testnet chain 7 (2026-12-04)

| รายการ | ค่า |
|---|---|
| node | `thaifi-testnet-validator` บน `65.21.110.118` (`/data/thaifi-testnet/`) |
| RPC | `http://65.21.110.118:8545` |
| fork จาก | block 29,989,487 (snapshot chain 17, 2026-12-03 17:00 UTC) |
| image | `ghcr.io/thaifi/thbos:thbos-v1.19.2-tc01-arm64` (`f8c09c44c373`) เก็บในเครื่องเท่านั้น |
| validator | key TC01 pubkey `7b258c08…ba80e`, network identity `8e331c71…` |
| เริ่มผลิต | 2026-12-04 13:33 UTC ที่ block 29,989,488 |
| ยืนยันแล้ว | ผลิต 5 blocks/วินาที, chainId `0x7`, finalized ขยับ, 0 error, restart ผ่าน 2 ครั้ง, DKG ceremony ของ epoch 1388 สำเร็จ, **ข้าม epoch boundary แรก (30,002,400 → epoch 1389) ผ่าน** (รอบ 4 — รอบก่อน panic ที่ peer manager เพราะ committee ใหม่ไม่อยู่ใน registry) |
| ยังไม่ยืนยัน | follow mode · ceremony ของ epoch 1389→1390 (players เป็น validator mainnet คาดว่า carry forward) |

ค้าง: handover บน chain (§5 ต้องใช้ Ledger) และการลบสำเนา key ของ validator mainnet ที่ `config/validator1/` บน .118 (เหลือจากการทดลองก่อนมี TC01 ไม่ได้ใช้แล้ว)

---

## 9. อ้างอิง

- `THBOS_HANDOFF.md` §4c และ §4a (วิธี seed)
- `THBOS_MULTIARCH_BUILD.md` (Dockerfile และวิธี build)
- `ADD_VALIDATOR_RUNBOOK.md` (payload ของ `addValidator`/`deactivateValidator`)
- โค้ด: `crates/consensus/src/tc01.rs`, `crates/consensus/src/epoch/manager/actor.rs` (`tc01_floor`), `crates/consensus/src/startup.rs`
- test: `cargo test -p tempo-consensus` ผ่าน 487 ตัว (TC01 เพิ่ม 7)
