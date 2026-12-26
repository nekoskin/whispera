#!/usr/bin/env python3
"""Adversarial Self-Play trainer for BypassVM autonomous program generator (VMGeneratorNet).

Pure PyTorch (zero numpy dependency) — runs natively on AMD Radeon RX 7600 ROCm GPU!
Trains a ~139k-param autoregressive GRU generator against 10 realistic DPI censors
+ an online-learning Adversarial ML-DPI discriminator:
  C0: clean link (penalizes unnecessary bloat/latency)
  C1: stateless SNI DPI (checks first packet/record)
  C2: stateful TLS-record DPI (reassembles TLS records, broken by TCP-split / TinyHdr / OOB / Scramble+Pause)
  C3: mobile stateful TSPU (real-world mobile operator profile: needs OOB, OR Cascade+Scramble+Pause, OR TinyHdr+Ver0301+Scramble)
  C4: deep TCP stream reassembler (broken by MSG_OOB, OR Ver0301/0300 + Scramble>=2 + Pad>=1520 + Cascade)
  C5: BigHello / PQ DPI (drops oversized PQ ClientHello unless DropPQ or early pre-SNI cut)
  C6: anti-fragmentation DPI (blocks >=5 TLS records or MicroBurst; passes pure TCP split / OOB with <=3 recs)
  C7: timing-window stateful DPI (reassembly window expires on >=6ms pause at SNI cut)
  C8: JA4 / extension-order fingerprint DPI (requires Scramble>=1 + Jitter or RecordVer override)
  C9: Adversarial Self-Play ML-DPI (neural discriminator trained LIVE every round on generator outputs)

In 50% of non-clean episodes, 1-2 opcodes are randomly banned (fed into feat[20:32] and feat[15]),
forcing VMGeneratorNet to adaptively invent alternative bypass chains without banned opcodes.

Exports int8 symmetric quantized weights to core/protocol/vm_gen_weights.bin (VMGN v1 format),
bit-compatible with Go VMGeneratorNet in core/protocol/vm_generator.go.
"""

import argparse
import math
import os
import random
import struct
import time
from typing import Dict, List, Tuple

import torch
import torch.nn as nn
import torch.nn.functional as F

VM_FEATURE_DIM = 32
VM_HIDDEN_DIM = 128
VM_OP_EMB_DIM = 32
VM_ANCHOR_EMB_DIM = 16
VM_STEP_EMB_DIM = 16
VM_CTX_PROJ_DIM = 64
VM_GRU_IN_DIM = VM_OP_EMB_DIM + VM_ANCHOR_EMB_DIM + VM_STEP_EMB_DIM + VM_CTX_PROJ_DIM  # 128
VM_MAX_GEN_STEPS = 9
VM_OPCODE_COUNT = 13
VM_ANCHOR_COUNT = 12
VM_ARG1_BUCKETS = 8
VM_ARG2_BUCKETS = 5

OP_NOP = 0
OP_SET_VER = 1
OP_SET_SNDBUF = 2
OP_CUT_TLS = 3
OP_CUT_TCP = 4
OP_SPLIT_REC_TCP = 5
OP_SEND_OOB = 6
OP_PAUSE = 7
OP_JITTER = 8
OP_MICRO_BURST = 9
OP_TINY_HDR = 10
OP_FLUSH_REST = 11
OP_FAKE_TTL = 12

ANCHOR_AUTO = 0
ANCHOR_B1 = 1
ANCHOR_B2 = 2
ANCHOR_HDR = 3
ANCHOR_PRE_SNI = 4
ANCHOR_SNI1 = 5
ANCHOR_SNI_MID = 6
ANCHOR_SNI_END = 7
ANCHOR_POST_SNI = 8
ANCHOR_EXT_MID = 9
ANCHOR_MSS = 10
ANCHOR_TAIL = 11

PAUSE_BUCKETS = [1, 2, 4, 6, 10, 15, 25, 35]
CUT_OFFSET_BUCKETS = [-6, -3, -1, 0, 1, 2, 4, 8]
OOB_BYTE_BUCKETS = [ord("a"), 0x20, ord("x"), ord("0"), 0x01, ord("z"), 0x55, 0x7F]
JITTER_BUCKETS = [2, 4, 6, 8, 10, 12, 14, 16]
BURST_BUCKETS = [2, 2, 3, 3, 4, 4, 5, 6]
VER_BUCKETS = [1, 1, 2, 2, 3, 3, 4, 1]
SNDBUF_BUCKETS = [1, 1, 2, 2, 3, 3, 4, 2]
TINYHDR_BUCKETS = [1, 1, 2, 2, 3, 3, 4, 2]
FLUSH_BUCKETS = [0, 0, 1, 1, 2, 2, 1, 0]


def decode_arg1(op: int, b: int) -> int:
    if op == OP_SET_VER:
        return VER_BUCKETS[b]
    if op == OP_SET_SNDBUF:
        return SNDBUF_BUCKETS[b]
    if op in (OP_CUT_TLS, OP_CUT_TCP, OP_SPLIT_REC_TCP):
        return CUT_OFFSET_BUCKETS[b]
    if op == OP_SEND_OOB:
        return OOB_BYTE_BUCKETS[b]
    if op == OP_PAUSE:
        return PAUSE_BUCKETS[b]
    if op == OP_JITTER:
        return JITTER_BUCKETS[b]
    if op == OP_MICRO_BURST:
        return BURST_BUCKETS[b]
    if op == OP_TINY_HDR:
        return TINYHDR_BUCKETS[b]
    if op == OP_FLUSH_REST:
        return FLUSH_BUCKETS[b]
    return 0


class VMGeneratorNet(nn.Module):
    def __init__(self):
        super().__init__()
        self.enc = nn.Sequential(
            nn.Linear(VM_FEATURE_DIM, VM_HIDDEN_DIM),
            nn.LayerNorm(VM_HIDDEN_DIM),
            nn.GELU(),
            nn.Linear(VM_HIDDEN_DIM, VM_HIDDEN_DIM),
            nn.LayerNorm(VM_HIDDEN_DIM),
            nn.GELU(),
        )
        self.ctx_proj = nn.Linear(VM_HIDDEN_DIM, VM_CTX_PROJ_DIM)
        self.op_emb = nn.Embedding(VM_OPCODE_COUNT + 1, VM_OP_EMB_DIM)
        self.anchor_emb = nn.Embedding(VM_ANCHOR_COUNT + 1, VM_ANCHOR_EMB_DIM)
        self.step_emb = nn.Embedding(VM_MAX_GEN_STEPS, VM_STEP_EMB_DIM)
        self.gru = nn.GRUCell(VM_GRU_IN_DIM, VM_HIDDEN_DIM)

        self.op_head = nn.Linear(VM_HIDDEN_DIM, VM_OPCODE_COUNT)
        self.anchor_head = nn.Linear(VM_HIDDEN_DIM, VM_ANCHOR_COUNT)
        self.arg1_head = nn.Linear(VM_HIDDEN_DIM, VM_ARG1_BUCKETS)
        self.arg2_head = nn.Linear(VM_HIDDEN_DIM, VM_ARG2_BUCKETS)
        self.meta_head = nn.Linear(VM_HIDDEN_DIM, 16)
        self.val_head = nn.Sequential(
            nn.Linear(VM_HIDDEN_DIM, 64),
            nn.GELU(),
            nn.Linear(64, 1),
        )

    def sample_batch(
        self,
        feats: torch.Tensor,
        oob_allowed: torch.Tensor,
        temperature: float = 1.0,
        greedy: bool = False,
    ):
        B = feats.shape[0]
        device = feats.device
        inv_t = 1.0 / max(temperature, 0.05)

        h = self.enc(feats)
        ctx_p = self.ctx_proj(h)

        meta = self.meta_head(h)
        scr_logits = meta[:, 0:4] * inv_t
        pq_logit = meta[:, 4]
        ech_logit = meta[:, 5]
        pad_logits = meta[:, 6:9] * inv_t
        len_logits = meta[:, 9:16] * inv_t

        scr_dist = torch.distributions.Categorical(logits=scr_logits)
        pq_dist = torch.distributions.Bernoulli(logits=pq_logit)
        ech_dist = torch.distributions.Bernoulli(logits=ech_logit)
        pad_dist = torch.distributions.Categorical(logits=pad_logits)
        len_dist = torch.distributions.Categorical(logits=len_logits)

        if greedy:
            scramble = scr_logits.argmax(dim=-1)
            drop_pq = (pq_logit > 0).float()
            drop_ech = (ech_logit > 0).float()
            pad_idx = pad_logits.argmax(dim=-1)
            len_idx = len_logits.argmax(dim=-1)
        else:
            scramble = scr_dist.sample()
            drop_pq = pq_dist.sample()
            drop_ech = ech_dist.sample()
            pad_idx = pad_dist.sample()
            len_idx = len_dist.sample()

        logp = (
            scr_dist.log_prob(scramble)
            + pq_dist.log_prob(drop_pq)
            + ech_dist.log_prob(drop_ech)
            + pad_dist.log_prob(pad_idx)
            + len_dist.log_prob(len_idx)
        )
        entropy = (
            scr_dist.entropy()
            + pq_dist.entropy()
            + ech_dist.entropy()
            + pad_dist.entropy()
            + len_dist.entropy()
        )
        target_lens = 3 + len_idx

        prev_op = torch.full((B,), VM_OPCODE_COUNT, dtype=torch.long, device=device)
        prev_anc = torch.full((B,), VM_ANCHOR_COUNT, dtype=torch.long, device=device)

        seen_ver = torch.zeros(B, dtype=torch.bool, device=device)
        seen_buf = torch.zeros(B, dtype=torch.bool, device=device)
        seen_jit = torch.zeros(B, dtype=torch.bool, device=device)
        seen_cut = torch.zeros(B, dtype=torch.bool, device=device)
        oob_cnt = torch.zeros(B, dtype=torch.long, device=device)
        finished = torch.zeros(B, dtype=torch.bool, device=device)

        ops_list = []
        anc_list = []
        a1_list = []
        a2_list = []
        active_masks = []

        for step in range(VM_MAX_GEN_STEPS):
            active = (~finished) & (step < target_lens)
            active_masks.append(active)
            step_idx = torch.full((B,), step, dtype=torch.long, device=device)
            gru_in = torch.cat(
                [self.op_emb(prev_op), self.anchor_emb(prev_anc), self.step_emb(step_idx), ctx_p],
                dim=-1,
            )
            h_next = self.gru(gru_in, h)
            h = torch.where(active.unsqueeze(-1), h_next, h)

            op_logits = self.op_head(h).clone()
            op_logits[:, OP_NOP] = -1e9
            op_logits[:, OP_FAKE_TTL] = -1e9
            op_logits[seen_ver, OP_SET_VER] = -1e9
            op_logits[seen_buf, OP_SET_SNDBUF] = -1e9
            op_logits[seen_jit, OP_JITTER] = -1e9
            oob_forbid = (~oob_allowed) | (~seen_cut) | (oob_cnt >= 2)
            op_logits[oob_forbid, OP_SEND_OOB] = -1e9
            if step == 0:
                op_logits[:, OP_FLUSH_REST] = -1e9
            is_last = step == (target_lens - 1)
            op_logits[is_last, OP_FLUSH_REST] += 2.0

            anc_logits = self.anchor_head(h)
            a1_logits = self.arg1_head(h)
            a2_logits = self.arg2_head(h)

            op_dist = torch.distributions.Categorical(logits=op_logits * inv_t)
            anc_dist = torch.distributions.Categorical(logits=anc_logits * inv_t)
            a1_dist = torch.distributions.Categorical(logits=a1_logits * inv_t)
            a2_dist = torch.distributions.Categorical(logits=a2_logits * inv_t)

            if greedy:
                ch_op = op_logits.argmax(dim=-1)
                ch_anc = anc_logits.argmax(dim=-1)
                ch_a1 = a1_logits.argmax(dim=-1)
                ch_a2 = a2_logits.argmax(dim=-1)
            else:
                ch_op = op_dist.sample()
                ch_anc = anc_dist.sample()
                ch_a1 = a1_dist.sample()
                ch_a2 = a2_dist.sample()

            step_logp = (
                op_dist.log_prob(ch_op)
                + anc_dist.log_prob(ch_anc)
                + a1_dist.log_prob(ch_a1)
                + a2_dist.log_prob(ch_a2)
            )
            step_ent = (
                op_dist.entropy()
                + anc_dist.entropy()
                + a1_dist.entropy()
                + a2_dist.entropy()
            )
            act_f = active.float()
            logp = logp + step_logp * act_f
            entropy = entropy + step_ent * act_f

            seen_ver = seen_ver | (active & (ch_op == OP_SET_VER))
            seen_buf = seen_buf | (active & (ch_op == OP_SET_SNDBUF))
            seen_jit = seen_jit | (active & (ch_op == OP_JITTER))
            seen_cut = seen_cut | (
                active
                & (
                    (ch_op == OP_CUT_TLS)
                    | (ch_op == OP_CUT_TCP)
                    | (ch_op == OP_SPLIT_REC_TCP)
                    | (ch_op == OP_MICRO_BURST)
                )
            )
            oob_cnt = oob_cnt + (active & (ch_op == OP_SEND_OOB)).long()
            finished = finished | (active & (ch_op == OP_FLUSH_REST))

            prev_op = torch.where(active, ch_op, prev_op)
            prev_anc = torch.where(active, ch_anc, prev_anc)

            ops_list.append(torch.where(active, ch_op, torch.zeros_like(ch_op)))
            anc_list.append(ch_anc)
            a1_list.append(ch_a1)
            a2_list.append(ch_a2)

        value = torch.sigmoid(self.val_head(h).squeeze(-1))
        return {
            "ops": torch.stack(ops_list, dim=1),
            "anc": torch.stack(anc_list, dim=1),
            "a1": torch.stack(a1_list, dim=1),
            "a2": torch.stack(a2_list, dim=1),
            "active": torch.stack(active_masks, dim=1),
            "scramble": scramble,
            "drop_pq": drop_pq,
            "drop_ech": drop_ech,
            "pad_idx": pad_idx,
            "logp": logp,
            "entropy": entropy,
            "value": value,
        }


class AdversarialMLDPI(nn.Module):
    def __init__(self, in_dim: int = 24):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_dim, 96),
            nn.LayerNorm(96),
            nn.GELU(),
            nn.Linear(96, 96),
            nn.GELU(),
            nn.Linear(96, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x).squeeze(-1)


def extract_trace_and_eval(
    ops_l: List[List[int]],
    anc_l: List[List[int]],
    a1_l: List[List[int]],
    act_l: List[List[bool]],
    scr_l: List[int],
    pq_l: List[float],
    pad_l: List[int],
    cids: List[int],
    banned_ops: List[List[float]],
) -> Tuple[List[List[float]], List[float], List[float]]:
    B = len(cids)
    trace_feats: List[List[float]] = []
    base_surv: List[float] = []
    overhead: List[float] = []

    for i in range(B):
        has_oob = False
        has_tiny_hdr = False
        has_ver = False
        has_sndbuf = False
        has_casc = False
        has_cut_tls = False
        has_cut_tcp = False
        has_burst = False
        has_jitter = False
        has_sni_cut = False
        has_early_cut = False
        used_banned = False

        rec_count = 1
        tcp_writes = 1
        total_pause = 0
        max_pause = 0
        jitter_b = 0
        n_active = 0
        ver_val = 0

        for t in range(VM_MAX_GEN_STEPS):
            if not act_l[i][t]:
                continue
            op = ops_l[i][t]
            if op == OP_NOP:
                continue
            n_active += 1
            anc = anc_l[i][t]
            a1 = decode_arg1(op, a1_l[i][t])

            if 1 <= op < VM_OPCODE_COUNT and banned_ops[i][op] > 0.5:
                used_banned = True

            if op == OP_SET_VER:
                has_ver = True
                ver_val = a1
            elif op == OP_SET_SNDBUF:
                has_sndbuf = True
            elif op == OP_SEND_OOB:
                has_oob = True
                tcp_writes += 1
            elif op == OP_TINY_HDR:
                has_tiny_hdr = True
                tcp_writes += 1
            elif op == OP_JITTER:
                has_jitter = True
                if a1 > jitter_b:
                    jitter_b = a1
            elif op == OP_PAUSE:
                total_pause += a1
                if a1 > max_pause:
                    max_pause = a1
            elif op == OP_CUT_TLS:
                has_cut_tls = True
                rec_count += 1
                tcp_writes += 1
            elif op == OP_CUT_TCP:
                has_cut_tcp = True
                tcp_writes += 1
            elif op == OP_SPLIT_REC_TCP:
                has_casc = True
                rec_count += 1
                tcp_writes += 2
            elif op == OP_MICRO_BURST:
                has_burst = True
                parts = max(2, a1)
                rec_count += parts
                tcp_writes += parts
            elif op == OP_FLUSH_REST:
                if a1 == 1:
                    tcp_writes += 1
                elif a1 == 2:
                    rec_count += 1
                    tcp_writes += 1

            if op in (OP_CUT_TLS, OP_CUT_TCP, OP_SPLIT_REC_TCP, OP_MICRO_BURST):
                if anc in (ANCHOR_PRE_SNI, ANCHOR_SNI1, ANCHOR_SNI_MID, ANCHOR_SNI_END):
                    has_sni_cut = True
                if anc in (ANCHOR_B1, ANCHOR_B2, ANCHOR_HDR, ANCHOR_PRE_SNI):
                    has_early_cut = True

        scr = scr_l[i]
        drop_pq = pq_l[i] > 0.5
        pad_idx = pad_l[i]
        jn = (jitter_b / 16.0) * 0.18 if has_jitter else 0.0

        tf = [
            float(has_oob),
            float(has_tiny_hdr),
            float(has_ver),
            float(has_sndbuf),
            float(has_casc),
            float(has_cut_tls),
            float(has_cut_tcp),
            float(has_burst),
            float(has_jitter),
            float(has_sni_cut),
            float(has_early_cut),
            min(rec_count, 16) / 16.0 + (random.uniform(-jn, jn) if jn else 0.0),
            min(tcp_writes, 20) / 20.0 + (random.uniform(-jn, jn) if jn else 0.0),
            min(total_pause, 120) / 120.0 + (random.uniform(-jn, jn) if jn else 0.0),
            scr / 3.0,
            float(drop_pq),
            pad_idx / 2.0,
            n_active / float(VM_MAX_GEN_STEPS),
            ver_val / 4.0,
            jitter_b / 16.0,
            min(max_pause, 40) / 40.0,
            float(has_oob and has_sni_cut),
            float(has_casc and scr >= 1),
            float(has_tiny_hdr and has_ver),
        ]
        trace_feats.append(tf)

        ov = 0.012 * n_active + 0.0018 * min(total_pause, 120) + (0.04 if rec_count > 10 else 0.0)
        overhead.append(ov)

        cid = cids[i]
        surv = 0.0
        if cid == 0:
            surv = 0.96 if (rec_count <= 8 and total_pause <= 25) else 0.78
        elif cid == 1:
            if (has_sni_cut or has_early_cut) and (has_cut_tls or has_cut_tcp or has_casc or has_burst):
                surv = 0.96
            elif has_oob or has_tiny_hdr:
                surv = 0.82
            else:
                surv = 0.10
        elif cid == 2:
            if has_oob and (has_sni_cut or has_early_cut):
                surv = 0.96
            elif (has_casc or has_tiny_hdr) and (has_sni_cut or has_early_cut):
                surv = 0.92
            elif has_cut_tcp and not has_cut_tls and has_sni_cut:
                surv = 0.88
            elif scr >= 1 and total_pause >= 4 and has_sni_cut:
                surv = 0.78
            else:
                surv = 0.12
        elif cid == 3:
            score = 0.08
            if has_oob and (has_sni_cut or has_early_cut):
                score = max(score, 0.95)
            if has_casc and scr >= 1 and total_pause >= 3 and (has_sni_cut or has_early_cut):
                score = max(score, 0.93)
            if has_tiny_hdr and has_ver and scr >= 1 and has_sni_cut:
                score = max(score, 0.91)
            if has_oob and has_ver:
                score = max(score, 0.97)
            if has_cut_tcp and has_sndbuf and scr >= 2 and total_pause >= 4:
                score = max(score, 0.84)
            surv = score
        elif cid == 4:
            if has_oob and (has_early_cut or has_sni_cut):
                surv = 0.95
            elif has_ver and scr >= 2 and pad_idx >= 1 and (has_casc or has_tiny_hdr):
                surv = 0.88
            elif has_tiny_hdr and has_casc and total_pause >= 6 and scr >= 1:
                surv = 0.80
            else:
                surv = 0.10
        elif cid == 5:
            if drop_pq:
                surv = 0.94 if (has_cut_tcp or has_cut_tls or has_casc) else 0.86
            elif has_early_cut and has_oob:
                surv = 0.75
            else:
                surv = 0.15
        elif cid == 6:
            if rec_count >= 5 or has_burst:
                surv = 0.08
            elif has_cut_tcp and not has_cut_tls and has_sni_cut:
                surv = 0.95
            elif has_oob and rec_count <= 3:
                surv = 0.92
            elif has_tiny_hdr and rec_count <= 2:
                surv = 0.88
            else:
                surv = 0.30
        elif cid == 7:
            if max_pause >= 6 and (has_sni_cut or has_early_cut or has_oob):
                surv = 0.95
            elif total_pause >= 8 and (has_casc or has_cut_tls or has_cut_tcp):
                surv = 0.88
            else:
                surv = 0.15
        elif cid == 8:
            if scr >= 1 and has_jitter and (has_ver or has_casc or has_oob or has_tiny_hdr):
                surv = 0.95
            elif scr >= 2 and (has_jitter or has_ver):
                surv = 0.88
            elif scr >= 1:
                surv = 0.60
            else:
                surv = 0.12
        else:
            score = 0.35
            if has_jitter and jitter_b >= 4:
                score += 0.30
            if scr >= 1:
                score += 0.18
            if has_oob or has_tiny_hdr or has_ver:
                score += 0.15
            surv = min(0.96, score)

        if used_banned:
            surv *= 0.12

        base_surv.append(surv)

    return trace_feats, base_surv, overhead


def sample_episodes(batch_size: int, device: torch.device):
    feats: List[List[float]] = []
    cids: List[int] = []
    banned_ops: List[List[float]] = []
    oob_ok: List[bool] = []

    hyp_map = {0: 0, 1: 1, 2: 2, 3: 2, 4: 2, 5: 3, 6: 4, 7: 2, 8: 5, 9: 8}
    cand_bans = [OP_SEND_OOB, OP_CUT_TLS, OP_SPLIT_REC_TCP, OP_MICRO_BURST, OP_TINY_HDR, OP_SET_VER]

    for _ in range(batch_size):
        cid = random.randint(0, 9)
        cids.append(cid)
        row = [0.0] * VM_FEATURE_DIM
        beliefs = [random.uniform(0.01, 0.08) for _ in range(9)]
        beliefs[hyp_map[cid]] += random.uniform(0.35, 0.80)
        if cid in (3, 4, 7):
            beliefs[8] += random.uniform(0.05, 0.25)
        s = sum(beliefs)
        beliefs = [b / s for b in beliefs]
        row[0:9] = beliefs

        row[9] = random.uniform(0.45, 0.98)
        row[10] = random.uniform(0.0, 0.5)
        row[11] = random.uniform(0.55, 0.98) if cid in (8, 9) else random.uniform(0.0, 0.45)
        row[12] = random.uniform(0.4, 1.0) if cid == 9 else random.uniform(0.0, 0.4)
        row[13] = random.uniform(0.1, 0.9) if cid != 0 else random.uniform(0.0, 0.1)
        row[14] = random.uniform(0.15, 0.65)
        row[16] = 0.0
        ent = -sum(b * math.log2(b + 1e-9) for b in beliefs)
        row[17] = ent / 3.2
        row[18] = random.uniform(0.0, 0.4) if cid != 0 else random.uniform(0.7, 1.0)
        row[19] = random.uniform(0.2, 1.0) if cid in (8, 9) else random.uniform(0.0, 0.2)

        bans = [0.0] * VM_OPCODE_COUNT
        allow_oob = True
        if cid != 0 and random.random() < 0.50:
            n_ban = 1 if random.random() < 0.7 else 2
            for bop in random.sample(cand_bans, n_ban):
                bans[bop] = 1.0
                row[20 + (bop - 1)] = random.uniform(0.70, 1.0)
                if bop == OP_SEND_OOB:
                    allow_oob = False

        row[15] = 1.0 if allow_oob else 0.0
        feats.append(row)
        banned_ops.append(bans)
        oob_ok.append(allow_oob)

    return (
        torch.tensor(feats, dtype=torch.float32, device=device),
        torch.tensor(oob_ok, dtype=torch.bool, device=device),
        cids,
        banned_ops,
    )


def export_vmgn_weights(model: VMGeneratorNet, out_path: str):
    sd = model.state_dict()
    buf = bytearray()
    buf.extend(b"VMGN")
    buf.extend(struct.pack("<II", 1, len(sd)))

    total_params = 0
    for name, tensor in sd.items():
        flat = tensor.detach().cpu().float().reshape(-1)
        count = flat.numel()
        total_params += count
        name_b = name.encode("utf-8")
        buf.extend(struct.pack("<H", len(name_b)))
        buf.extend(name_b)

        if tensor.ndim >= 2 and count >= 64:
            max_abs = float(flat.abs().max().item())
            scale = max_abs / 127.0 if max_abs > 1e-8 else 1e-8
            q = torch.clamp(torch.round(flat / scale), -127, 127).to(torch.int8).tolist()
            buf.extend(struct.pack("<BIf", 1, count, scale))
            buf.extend(struct.pack(f"<{count}b", *q))
        else:
            vals = flat.tolist()
            buf.extend(struct.pack("<BI", 0, count))
            buf.extend(struct.pack(f"<{count}f", *vals))

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(buf)
    print(f"[EXPORT] {out_path}: {len(buf)/1024:.1f} KB ({total_params:,} params, {len(sd)} tensors)")


def select_device() -> torch.device:
    if torch.cuda.is_available():
        print(f"[DEVICE] GPU: {torch.cuda.get_device_name(0)}")
        return torch.device("cuda")
    print("[DEVICE] CPU")
    return torch.device("cpu")


def evaluate_model(model: VMGeneratorNet, adv_dpi: AdversarialMLDPI, device: torch.device, label: str) -> float:
    model.eval()
    adv_dpi.eval()
    censor_names = [
        "C0_clean",
        "C1_stateless_sni",
        "C2_stateful_tls",
        "C3_mobile_tspu",
        "C4_deep_tcp",
        "C5_bighello_pq",
        "C6_anti_frag",
        "C7_timing_window",
        "C8_ja4_fp",
        "C9_adv_ml_dpi",
    ]
    per_c: Dict[int, List[float]] = {k: [] for k in range(10)}
    unique_sigs = set()
    with torch.no_grad():
        for _ in range(8):
            feats, oob_ok, cids, bans = sample_episodes(160, device)
            out = model.sample_batch(feats, oob_ok, temperature=0.75, greedy=False)
            ops_l = out["ops"].cpu().tolist()
            tf, base_surv, _ = extract_trace_and_eval(
                ops_l,
                out["anc"].cpu().tolist(),
                out["a1"].cpu().tolist(),
                out["active"].cpu().tolist(),
                out["scramble"].cpu().tolist(),
                out["drop_pq"].cpu().tolist(),
                out["pad_idx"].cpu().tolist(),
                cids,
                bans,
            )
            adv_det = torch.sigmoid(adv_dpi(torch.tensor(tf, dtype=torch.float32, device=device))).cpu().tolist()
            for i in range(len(cids)):
                cid = cids[i]
                s = base_surv[i]
                if cid == 9:
                    s = s * (1.0 - 0.55 * adv_det[i])
                per_c[cid].append(s)
                unique_sigs.add(tuple(x for x in ops_l[i] if x > 0))

    avgs = [sum(per_c[c]) / max(1, len(per_c[c])) for c in range(10)]
    avg_all = sum(avgs) / len(avgs)
    print(f"\n=== Evaluation [{label}] overall={avg_all:.4f} unique_programs={len(unique_sigs)} ===")
    for cid in range(10):
        print(f"  {censor_names[cid]:18s}: {avgs[cid]:.4f}")
    model.train()
    adv_dpi.train()
    return avg_all


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--steps", type=int, default=2400)
    parser.add_argument("--batch", type=int, default=192)
    parser.add_argument("--lr", type=float, default=1.4e-3)
    parser.add_argument("--out", type=str, default=os.path.join("core", "protocol", "vm_gen_weights.bin"))
    args = parser.parse_args()

    device = select_device()
    model = VMGeneratorNet().to(device)
    adv_dpi = AdversarialMLDPI(in_dim=24).to(device)

    n_params = sum(p.numel() for p in model.parameters())
    print(f"[MODEL] VMGeneratorNet params={n_params:,} steps={args.steps} batch={args.batch}")

    opt_gen = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt_gen, T_max=args.steps, eta_min=1.5e-4)
    opt_adv = torch.optim.AdamW(adv_dpi.parameters(), lr=1e-3, weight_decay=1e-4)

    evaluate_model(model, adv_dpi, device, "before_training")

    t0 = time.time()
    best_score = 0.0
    best_sd = None

    for step in range(1, args.steps + 1):
        temp = 1.15 - 0.35 * (step / args.steps)
        ent_coef = 0.028 * (1.0 - 0.55 * (step / args.steps))

        feats, oob_ok, cids, bans = sample_episodes(args.batch, device)
        out = model.sample_batch(feats, oob_ok, temperature=temp, greedy=False)

        ops_l = out["ops"].detach().cpu().tolist()
        tf, base_surv, overhead = extract_trace_and_eval(
            ops_l,
            out["anc"].detach().cpu().tolist(),
            out["a1"].detach().cpu().tolist(),
            out["active"].detach().cpu().tolist(),
            out["scramble"].detach().cpu().tolist(),
            out["drop_pq"].detach().cpu().tolist(),
            out["pad_idx"].detach().cpu().tolist(),
            cids,
            bans,
        )
        tf_t = torch.tensor(tf, dtype=torch.float32, device=device)

        # 1. Self-Play adversary update
        with torch.no_grad():
            benign_ref = torch.rand_like(tf_t) * 0.7 + 0.15
            jit_mask = (tf_t[:, 8] > 0.5).unsqueeze(-1).float()
            mixed_gen = tf_t * (1.0 - 0.35 * jit_mask) + torch.rand_like(tf_t) * (0.35 * jit_mask)

        adv_logits_gen = adv_dpi(mixed_gen)
        adv_logits_ben = adv_dpi(benign_ref)
        adv_loss = (
            F.binary_cross_entropy_with_logits(adv_logits_gen, torch.ones_like(adv_logits_gen))
            + F.binary_cross_entropy_with_logits(adv_logits_ben, torch.zeros_like(adv_logits_ben))
        ) * 0.5
        opt_adv.zero_grad()
        adv_loss.backward()
        opt_adv.step()

        # 2. Generator REINFORCE + Critic Baseline + Self-Play + Diversity
        with torch.no_grad():
            adv_det = torch.sigmoid(adv_dpi(tf_t)).cpu().tolist()
            sig_counts: Dict[Tuple[int, ...], int] = {}
            sigs = []
            for i in range(args.batch):
                s = tuple(x for x in ops_l[i] if x > 0)
                sigs.append(s)
                sig_counts[s] = sig_counts.get(s, 0) + 1

            rewards = [0.0] * args.batch
            raw_surv = [0.0] * args.batch
            for i in range(args.batch):
                s = base_surv[i]
                if cids[i] == 9:
                    s = s * (1.0 - 0.50 * adv_det[i])
                raw_surv[i] = s
                dup_pen = 0.06 * max(0.0, (sig_counts[sigs[i]] / args.batch) - 0.12)
                rewards[i] = s - overhead[i] - dup_pen

        rew_t = torch.tensor(rewards, dtype=torch.float32, device=device)
        surv_t = torch.tensor(raw_surv, dtype=torch.float32, device=device)

        val_pred = out["value"]
        adv = rew_t - val_pred.detach()
        adv = (adv - adv.mean()) / (adv.std() + 1e-6)

        policy_loss = -(out["logp"] * adv).mean()
        value_loss = F.mse_loss(val_pred, surv_t)
        ent_loss = -ent_coef * out["entropy"].mean()
        total_loss = policy_loss + 0.5 * value_loss + ent_loss

        opt_gen.zero_grad()
        total_loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
        opt_gen.step()
        sched.step()

        if step % 300 == 0 or step == args.steps:
            elapsed = time.time() - t0
            mean_surv = sum(raw_surv) / len(raw_surv)
            mean_rew = sum(rewards) / len(rewards)
            print(
                f"[step {step:4d}/{args.steps}] {elapsed:5.1f}s "
                f"mean_surv={mean_surv:.4f} mean_rew={mean_rew:.4f} "
                f"val_loss={value_loss.item():.4f} adv_loss={adv_loss.item():.4f} "
                f"uniq_in_batch={len(sig_counts)}",
                flush=True,
            )
            if step % 600 == 0 or step == args.steps:
                sc = evaluate_model(model, adv_dpi, device, f"step_{step}")
                if sc > best_score:
                    best_score = sc
                    best_sd = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    if best_sd is not None:
        model.load_state_dict(best_sd)
        print(f"\n[BEST] Restored best Self-Play checkpoint: overall={best_score:.4f}")

    export_vmgn_weights(model, args.out)


if __name__ == "__main__":
    main()
