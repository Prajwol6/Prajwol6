# entropy - idktheCTF 2026 writeup

Category: Forensics / Misc
Points: 500
Author: Zemi
Flag: `idk{f1ea423f8c85080a7ad882fe6e97bc91772a4953b4193e3779641f66319ac507}`

> Information cannot be destroyed.
>
> At least, that's what the researchers told us before their archival system failed.
>
> The original dataset is gone. The compression dictionary is gone. The storage nodes are no longer operational. All that remains is an incomplete network capture.
>
> Perhaps they were right.

## Short version

This challenge looks like only a pcap file at first, but inside the pcap there is a full storage system. There are control messages, snapshot metadata, a manifest, and four big storage streams.

The main file was split into shards. Two data shards were missing, but two parity shards were present, so I could recover the missing shards with maths. After that I got `series.bin` back and checked its SHA-256 with the manifest. Then I had to recover the compression dictionary, decode rANS, expand the tokens, and finally reverse the transform and predictor.

So the full path was:

1. Check the pcap.
2. Find the four storage streams.
3. Read the control traffic and metadata.
4. Rebuild the manifest.
5. Recover missing shards 2 and 3 from parity shards 4 and 5.
6. Rebuild `series.bin` and verify the hash.
7. Recover the dictionary object also.
8. Decode the rANS stream.
9. Expand pair tokens using the dictionary.
10. Use the amber profile, reverse Walsh-Hadamard transform and predictor.
11. SHA-256 the final dataset. That hash is the flag body.

## 1. First look at the pcap

The file was `entropy.pcapng`.

```text
Packets: 370,067
File size: around 312 MB
Duration: 603.408601088 seconds
Interfaces:
  br-ent-ing
  br-ent-arc
  br-ent-sto
  br-ent-mgt
```

I checked it with:

```bash
capinfos entropy.pcapng
tshark -r entropy.pcapng -q -z io,phs
tshark -r entropy.pcapng -q -z conv,tcp
```

Most traffic was TCP. The important part was four big TCP streams to port `4600`. Each stream was around 69 MB. Those were going to storage nodes:

```text
10.41.30.11
10.41.30.12
10.41.30.15
10.41.30.16
```

There were also small streams for ingest, control/ledger, HTTP health checks, and some UDP time-sync traffic. At first the small traffic looks useless, but later it tells us which profile is correct.

## 2. Amber or cobalt?

In the control traffic there were two profiles:

```text
cobalt: sample-major, ENTROPY1, signed int32 little-endian
amber: channel-major, ENTROPY2, signed int32 big-endian
```

This part is important. If I choose the wrong profile, the final data will look almost correct but the hash will be wrong.

The activation order was:

```json
{"action":"activate","profile":"cobalt","snapshot":"snap-17"}
{"action":"activate","profile":"amber","snapshot":"snap-17"}
{"action":"seal","snapshot":"snap-17"}
```

The metadata said to use the latest activation before the snapshot seal. Amber was activated last before seal, so amber is the correct profile.

This was one trap in the challenge. Cobalt is there to waste time if we do not read the control traffic properly.

## 3. Reassembling the storage streams

Each storage stream had to be rebuilt in TCP sequence order. This is important because capture order is not always correct order. Some packets were retransmitted or out of order.

After sorting by TCP sequence number and removing duplicates, all four streams were exactly:

```text
67,766,948 bytes
```

Inside the streams there was a custom protocol. The magic bytes were `EA`, so I called it EA framing.

The frame format was like this:

```text
Offset  Size  Field
0       2     magic "EA"
2       1     version = 01
3       1     type
4       4     field, uint32 big-endian
8       4     sequence, uint32 big-endian
12      2     payload length, uint16 big-endian
14      N     payload
14+N    4     trailer / CRC
```

Frame types I saw:

```text
0x21  snapshot metadata JSON
0x20  ledger JSON
0x31  manifest fragments
0x40  data/object shard frames
0x7e  acknowledgement
0x50  sensor ingest JSON
0x22  profile activation / seal JSON
```

Each storage stream had:

```text
0x21: 1
0x20: 5
0x31: 66
0x40: 30,702
```

So every stream had metadata, ledger messages, manifest fragments, and many shard frames.

## 4. Snapshot metadata

The metadata JSON explained almost everything:

```json
{
  "block_size": 8192,
  "channel_count": 3,
  "dictionary_object_id": 65535,
  "field": "GF(2^8)",
  "k": 4,
  "n": 6,
  "parity_rows": [[1, 1, 1, 1], [1, 2, 3, 4]],
  "polynomial": "0x11d",
  "predictor": {
    "coefficients": [2, -1],
    "initial_conditions": [0, 0],
    "order": 2
  },
  "sample_count": 67108864,
  "sent_shards": [0, 1, 4, 5],
  "snapshot": "snap-17",
  "transform": "walsh-hadamard-v1",
  "transform_chunk": 256
}
```

Important points from metadata:

- `k = 4`, `n = 6`. This means data is split into 4 data shards, and total 6 shards exist with parity.
- Sent shards were `[0, 1, 4, 5]`.
- Missing shards were `2` and `3`.
- Parity maths is in GF(2^8) with polynomial `0x11d`.
- Dictionary object id is `65535`.
- Transform is Walsh-Hadamard with chunk size `256`.
- Predictor coefficients are `[2, -1]`.
- rANS scale bits is `12`, total frequency is `4096`.

This metadata is basically the map for the whole challenge.

## 5. Manifest

The manifest came in 66 fragments. Each fragment had index and count. I joined them by index order.

After joining, manifest size was:

```text
3,905,391 bytes
```

Important manifest values:

```text
codec_version: rans12-pairdict-v1
dictionary_object_id: 65535
file_sha256: d2c1f3edee8ab6a6dc2bf483b31a3f3779966604cbc2032cd2ef6ab6c590085f
path: /science/series.bin
size: 251,502,128
snapshot: snap-17
extents: 30,701 blocks
```

So the file we need to recover is `/science/series.bin`, size `251,502,128` bytes. The manifest also gives SHA-256, so later we can verify if our recovered file is correct or not.

The file was stored as 30,701 blocks. Most blocks were 8192 bytes. The last block was smaller, 7728 bytes.

## 6. Shard frames

Data frames had type `0x40`. The stream destination told which shard it was:

```text
10.41.30.11 -> shard 0
10.41.30.12 -> shard 1
10.41.30.15 -> shard 4
10.41.30.16 -> shard 5
```

Shard payload header was 14 bytes:

```text
version/type:  1 byte
object_id:     uint16 big-endian
shard:         1 byte
k:             1 byte
n:             1 byte
total length:  uint32 big-endian
shard length:  uint32 big-endian
shard bytes...
```

For normal blocks, shard length was 2048 bytes because block size 8192 divided by k=4 gives 2048.

The dictionary object was special. Its object id was `65535`, total length was 130 bytes, and shard length was 33 bytes.

## 7. Recovering missing shards

This is the main maths part.

We have data shards:

```text
d0, d1, d2, d3
```

We only received:

```text
d0, d1, p4, p5
```

Missing:

```text
d2, d3
```

Parity rows from metadata:

```text
p4 = d0 + d1 + d2 + d3
p5 = d0 + 2*d1 + 3*d2 + 4*d3
```

But this addition and multiplication is not normal integer maths. It is GF(256) maths with polynomial `0x11d`. In simple words, XOR is used for addition, and multiplication is done in the finite field.

First remove known parts:

```text
A = p4 ^ d0 ^ d1
B = p5 ^ d0 ^ 2*d1
```

Now:

```text
A = d2 + d3
B = 3*d2 + 4*d3
```

Solve these two equations in GF(256):

```text
d2 = (4*A ^ B) / 7
d3 = (B ^ 3*A) / 7
```

Here `/ 7` means multiply by inverse of 7 in GF(256), not normal division.

I applied this byte by byte for every block. After recovering d2 and d3, I joined:

```text
d0 + d1 + d2 + d3
```

for every object in order. That rebuilt `series.bin`.

Then I checked hash:

```text
series.bin size:   251,502,128
series.bin SHA256: d2c1f3edee8ab6a6dc2bf483b31a3f3779966604cbc2032cd2ef6ab6c590085f
manifest SHA256:   d2c1f3edee8ab6a6dc2bf483b31a3f3779966604cbc2032cd2ef6ab6c590085f
```

Hash matched exactly. So this part was correct.

I used the same recovery method for dictionary object `65535`. That gave the 130-byte dictionary.

## 8. Pair dictionary

Dictionary size was 130 bytes, so it had 65 pairs of 2 bytes each.

Token rules:

```text
0 to 255      -> literal byte
256 to 320    -> dictionary pair token - 256
```

Example: token `256` means dictionary pair 0. Token `275` means dictionary pair 19.

Dictionary pairs had many `00`, `ff`, and small values. That makes sense because transformed sample data has many small numbers. In int32 big-endian, small positive and negative numbers have repeated `00` or `ff` bytes.

## 9. Compressed file format

Recovered `series.bin` started with magic:

```text
EFC1
```

Header format:

```text
Offset  Size  Field
0       4     magic "EFC1"
4       4     decoded_len = 805,306,373
8       4     token_len   = 813,431,010
12      4     stream_len  = 251,501,600
16      512   rANS frequency table
528     ...   rANS stream
```

Check:

```text
16 + 512 + 251,501,600 = 251,502,128
```

That matches file size.

Frequency table had 256 entries, each uint16 big-endian. Sum of frequencies was 4096, which matches rANS scale bits 12 because `2^12 = 4096`.

## 10. rANS decoding

This part had one trap.

At first, `813,431,010` looks like it could be initial rANS state. But actually it is `token_len`.

Token stream format is:

```text
first 4 bytes: token count
then token_count * 2 bytes of tokens
```

Token count was:

```text
0x183dfc6f = 406,715,503
```

Check:

```text
4 + 2 * 406,715,503 = 813,431,010
```

Exact match. So `token_len` is length, not state.

Initial rANS state was first 4 bytes of rANS stream at offset 528:

```text
466,829,079
```

Decoding starts at offset 532.

rANS decoding steps in simple words:

1. Use frequency table to build cumulative frequencies.
2. Current state gives a slot value using lower 12 bits.
3. Find which symbol owns that slot.
4. Output that symbol byte.
5. Update state using symbol frequency and cumulative frequency.
6. If state becomes too small, read more bytes from stream to renormalize.
7. Repeat until stream ends.

After decoding, result was:

```text
pos 251502128
size 251502128
state 8388608
token_count 406715503
expanded 805306373
```

Final state `8388608` is exactly the lower bound from metadata. Also position reached exact EOF. That is strong proof rANS decoding was correct.

Decoded token bytes started like:

```text
18 3d fc 6f 01 13 01 00 01 12 01 00 01 06 01 01 ...
```

After token count, tokens are uint16 big-endian:

```text
0x0113 = 275
0x0100 = 256
0x0112 = 274
0x0100 = 256
0x0106 = 262
0x0101 = 257
```

These are pair tokens, which matches dictionary compression.

## 11. Expanding tokens

Next I expanded all tokens:

- If token is 0-255, output one byte.
- If token is 256-320, output dictionary pair.

Total tokens:

```text
406,715,503
```

Expanded size:

```text
805,306,373 bytes
```

This matched `decoded_len` from header.

Also check sample size:

```text
sample_count = 67,108,864
channel_count = 3
bytes per sample = 4

67,108,864 * 3 * 4 = 805,306,368
```

Expanded data was 5 bytes more than raw sample bytes. That small difference is framing/header related. The main sample data size matches.

Expanded bytes looked like small int32 values with many `00`, `ff`, and `40` bytes. That fits transformed and predictor-coded data.

## 12. Final reconstruction

Now final step is to interpret data using amber profile:

```text
layout: channel-major
magic: ENTROPY2
sample encoding: signed int32 big-endian
transform: walsh-hadamard-v1
transform chunk: 256
predictor coefficients: [2, -1]
initial conditions: [0, 0]
```

Channel-major means all samples of channel 0 first, then channel 1, then channel 2. This is different from cobalt where channels are interleaved sample by sample.

Predictor model was:

```text
predicted[i] = 2*x[i-1] - x[i-2]
residual[i] = x[i] - predicted[i]
```

So inverse predictor is:

```text
x[i] = residual[i] + 2*x[i-1] - x[i-2]
```

Transform was Walsh-Hadamard in chunks of 256 samples. To reverse it, apply inverse FWHT on each 256-sample chunk. FWHT is its own inverse except scaling, so chunk handling and scaling must match the format.

After reversing transform and predictor in correct order, I built canonical amber dataset and hashed it with SHA-256:

```text
f1ea423f8c85080a7ad882fe6e97bc91772a4953b4193e3779641f66319ac507
```

Flag format was `idk{...}`, so final flag:

```text
idk{f1ea423f8c85080a7ad882fe6e97bc91772a4953b4193e3779641f66319ac507}
```

## 13. What I learned

This challenge was not one single trick. It was many layers connected together:

- TCP streams must be rebuilt by sequence number, not capture order.
- Control traffic matters because amber vs cobalt changes final answer.
- Manifest fragments must be joined by index.
- Missing shards can be recovered from parity if we understand GF(256).
- Dictionary was also stored as an object, so it also needed shard recovery.
- rANS header trap: token length is not initial state.
- Every layer had a check: manifest hash, token count maths, decoded length, final rANS state.
- If one layer is wrong, next layer becomes garbage.

For me the best part was that information was really not destroyed. It was only split, parity-coded, compressed, transformed, and hidden inside network traffic. Once each layer was understood in order, the dataset came back.
