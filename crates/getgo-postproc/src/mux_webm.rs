//! Mux فيديو+صوت WebM/Matroska بـ Rust صافي (stream-copy، بلا FFmpeg).
//! يقرا EBML: Tracks + Clusters/SimpleBlocks من ملفين (vp9 + opus مثلا)،
//! يعاود ترقيم tracks (1=فيديو، 2=صوت) ويدمج blocks بترتيب timestamp.
//! حدود: SimpleBlock/Block فقط؛ BlockGroup يُقرا block تاعو؛ ما كاينش Cues/SeekHead
//! في المخرج (المشغلات تقرا بلا بيهم، والبحث seeking يقدر يكون أبطأ).

use crate::mux_mp4::{MuxError, MuxReport};

fn err<T>(m: impl Into<String>) -> Result<T, MuxError> { Err(MuxError(m.into())) }

const ID_EBML: u32 = 0x1A45_DFA3;
const ID_SEGMENT: u32 = 0x1853_8067;
const ID_INFO: u32 = 0x1549_A966;
const ID_TRACKS: u32 = 0x1654_AE6B;
const ID_TRACK_ENTRY: u32 = 0xAE;
const ID_TRACK_NUMBER: u32 = 0xD7;
const ID_TRACK_UID: u32 = 0x73C5;
const ID_TRACK_TYPE: u32 = 0x83;
const ID_CLUSTER: u32 = 0x1F43_B675;
const ID_TIMESTAMP: u32 = 0xE7;
const ID_SIMPLE_BLOCK: u32 = 0xA3;
const ID_BLOCK_GROUP: u32 = 0xA0;
const ID_BLOCK: u32 = 0xA1;
const ID_TIMESTAMP_SCALE: u32 = 0x2AD7_B1;
const ID_DURATION: u32 = 0x4489;

#[derive(Clone, Copy, Debug)]
struct Elem { id: u32, start: usize, header: usize, size: usize } // size = payload size
impl Elem {
    fn payload<'a>(&self, d: &'a [u8]) -> &'a [u8] { &d[self.start + self.header..self.start + self.header + self.size] }
    fn whole<'a>(&self, d: &'a [u8]) -> &'a [u8] { &d[self.start..self.start + self.header + self.size] }
    fn end(&self) -> usize { self.start + self.header + self.size }
}

fn read_id(d: &[u8], i: usize) -> Result<(u32, usize), MuxError> {
    if i >= d.len() { return err("ebml truncated id"); }
    let first = d[i];
    let len = if first & 0x80 != 0 { 1 } else if first & 0x40 != 0 { 2 }
        else if first & 0x20 != 0 { 3 } else if first & 0x10 != 0 { 4 }
        else { return err("ebml bad id vint"); };
    if i + len > d.len() { return err("ebml truncated id"); }
    let mut id = 0u32;
    for k in 0..len { id = (id << 8) | d[i + k] as u32; }
    Ok((id, len))
}
fn read_size(d: &[u8], i: usize) -> Result<(Option<usize>, usize), MuxError> {
    if i >= d.len() { return err("ebml truncated size"); }
    let first = d[i];
    let mut len = 1usize;
    let mut mask = 0x80u8;
    while len <= 8 && first & mask == 0 { len += 1; mask >>= 1; }
    if len > 8 || i + len > d.len() { return err("ebml bad size vint"); }
    let mut val = (first & !mask) as u64;
    for k in 1..len { val = (val << 8) | d[i + k] as u64; }
    let unknown = val == (1u64 << (7 * len)) - 1;
    Ok((if unknown { None } else { Some(val as usize) }, len))
}
fn elems(d: &[u8], mut i: usize, end: usize) -> Result<Vec<Elem>, MuxError> {
    let mut out = Vec::new();
    while i < end {
        let start = i;
        let (id, id_len) = read_id(d, i)?;
        i += id_len;
        let (size, size_len) = read_size(d, i)?;
        i += size_len;
        let header = i - start;
        let payload_size = match size {
            Some(s) => s,
            None => end - i, // unknown size: حتى نهاية الأب (Segment/Cluster)
        };
        if i + payload_size > end && size.is_some() { return err("ebml element overruns parent"); }
        let payload_size = payload_size.min(end - i);
        out.push(Elem { id, start, header, size: payload_size });
        i += payload_size;
    }
    Ok(out)
}
fn uint_payload(p: &[u8]) -> u64 { p.iter().fold(0u64, |a, &b| (a << 8) | b as u64) }

fn write_id(out: &mut Vec<u8>, id: u32) {
    let bytes = id.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(3);
    out.extend_from_slice(&bytes[start..]);
}
fn write_size(out: &mut Vec<u8>, size: usize) {
    // أصغر vint يستوعب القيمة (مع حجز قيمة unknown)
    for len in 1..=8usize {
        let max = (1u64 << (7 * len)) - 2;
        if (size as u64) <= max {
            let mut val = (size as u64) | (1u64 << (7 * len));
            let mut buf = vec![0u8; len];
            for k in (0..len).rev() { buf[k] = (val & 0xff) as u8; val >>= 8; }
            out.extend_from_slice(&buf);
            return;
        }
    }
    unreachable!()
}
fn write_elem(out: &mut Vec<u8>, id: u32, payload: &[u8]) {
    write_id(out, id);
    write_size(out, payload.len());
    out.extend_from_slice(payload);
}
fn write_uint_elem(out: &mut Vec<u8>, id: u32, val: u64) {
    let bytes = val.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    write_elem(out, id, &bytes[start..]);
}

#[derive(Clone, Debug)]
struct Block { abs_time: i64, payload: Vec<u8> } // payload بلا track vint (يبدا بـ timecode)
#[derive(Clone, Debug)]
struct WebmTrack {
    entry_children: Vec<(u32, Vec<u8>)>, // (id, payload) بلا TrackNumber/UID
    track_type: u64,
    blocks: Vec<Block>,
}
struct ParsedWebm { ebml_header: Vec<u8>, info_children: Vec<(u32, Vec<u8>)>, timestamp_scale: u64, tracks: Vec<WebmTrack> }

fn parse_webm(d: &[u8]) -> Result<ParsedWebm, MuxError> {
    let top = elems(d, 0, d.len())?;
    let ebml = top.iter().find(|e| e.id == ID_EBML).ok_or_else(|| MuxError("not WebM/Matroska (no EBML header)".into()))?;
    let segment = top.iter().find(|e| e.id == ID_SEGMENT).ok_or_else(|| MuxError("no Segment".into()))?;
    let seg_kids = elems(d, segment.start + segment.header, segment.end())?;
    let mut info_children = Vec::new();
    let mut timestamp_scale = 1_000_000u64;
    if let Some(info) = seg_kids.iter().find(|e| e.id == ID_INFO) {
        for kid in elems(d, info.start + info.header, info.end())? {
            if kid.id == ID_TIMESTAMP_SCALE { timestamp_scale = uint_payload(kid.payload(d)); }
            if kid.id != ID_DURATION { info_children.push((kid.id, kid.payload(d).to_vec())); }
        }
    }
    // tracks
    let tracks_elem = seg_kids.iter().find(|e| e.id == ID_TRACKS)
        .ok_or_else(|| MuxError("no Tracks".into()))?;
    let mut tracks: Vec<(u64, WebmTrack)> = Vec::new(); // (old number, track)
    for entry in elems(d, tracks_elem.start + tracks_elem.header, tracks_elem.end())? {
        if entry.id != ID_TRACK_ENTRY { continue; }
        let mut number = 0u64;
        let mut track_type = 0u64;
        let mut children = Vec::new();
        for kid in elems(d, entry.start + entry.header, entry.end())? {
            match kid.id {
                ID_TRACK_NUMBER => number = uint_payload(kid.payload(d)),
                ID_TRACK_UID => {}
                ID_TRACK_TYPE => { track_type = uint_payload(kid.payload(d)); children.push((kid.id, kid.payload(d).to_vec())); }
                _ => children.push((kid.id, kid.payload(d).to_vec())),
            }
        }
        tracks.push((number, WebmTrack { entry_children: children, track_type, blocks: Vec::new() }));
    }
    if tracks.is_empty() { return err("no track entries"); }
    // clusters/blocks
    for cluster in seg_kids.iter().filter(|e| e.id == ID_CLUSTER) {
        let kids = elems(d, cluster.start + cluster.header, cluster.end())?;
        let mut cluster_ts: i64 = 0;
        for kid in &kids {
            if kid.id == ID_TIMESTAMP { cluster_ts = uint_payload(kid.payload(d)) as i64; }
        }
        let handle_block = |payload: &[u8], tracks: &mut Vec<(u64, WebmTrack)>| -> Result<(), MuxError> {
            let (track_no, vint_len) = {
                // track number = vint بلا marker
                let first = *payload.first().ok_or_else(|| MuxError("empty block".into()))?;
                let mut len = 1usize; let mut mask = 0x80u8;
                while len <= 8 && first & mask == 0 { len += 1; mask >>= 1; }
                if payload.len() < len + 3 { return err("block too short"); }
                let mut val = (first & !mask) as u64;
                for k in 1..len { val = (val << 8) | payload[k] as u64; }
                (val, len)
            };
            let rel = i16::from_be_bytes(payload[vint_len..vint_len + 2].try_into().unwrap()) as i64;
            let rest = payload[vint_len + 2..].to_vec(); // flags + frames كما هي (lacing محفوظ)
            if let Some((_, t)) = tracks.iter_mut().find(|(n, _)| *n == track_no) {
                t.blocks.push(Block { abs_time: cluster_ts + rel, payload: rest });
            }
            Ok(())
        };
        for kid in &kids {
            match kid.id {
                ID_SIMPLE_BLOCK => handle_block(kid.payload(d), &mut tracks)?,
                ID_BLOCK_GROUP => {
                    for sub in elems(d, kid.start + kid.header, kid.end())? {
                        if sub.id == ID_BLOCK { handle_block(sub.payload(d), &mut tracks)?; }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(ParsedWebm {
        ebml_header: ebml.whole(d).to_vec(),
        info_children, timestamp_scale,
        tracks: tracks.into_iter().map(|(_, t)| t).collect(),
    })
}

/// دمج ملف فيديو WebM + ملف صوت WebM في ملف واحد (track1=فيديو، track2=صوت).
pub fn mux_webm(video: &[u8], audio: &[u8]) -> Result<(Vec<u8>, MuxReport), MuxError> {
    let vf = parse_webm(video)?;
    let af = parse_webm(audio)?;
    let vtrack = vf.tracks.iter().find(|t| t.track_type == 1)
        .ok_or_else(|| MuxError("video input has no video track (type 1)".into()))?.clone();
    let atrack = af.tracks.iter().find(|t| t.track_type == 2)
        .ok_or_else(|| MuxError("audio input has no audio track (type 2)".into()))?.clone();
    if vtrack.blocks.is_empty() || atrack.blocks.is_empty() { return err("empty track blocks"); }
    // توحيد timestamp scale على تاع الفيديو؛ أوقات الصوت تتحول إذا اختلف
    let scale = vf.timestamp_scale.max(1);
    let conv = |t: i64, from: u64| -> i64 {
        if from == scale { t } else { (t as i128 * from as i128 / scale as i128) as i64 }
    };
    let mut blocks: Vec<(i64, u8, &Block)> = Vec::new();
    for b in &vtrack.blocks { blocks.push((b.abs_time, 1, b)); }
    for b in &atrack.blocks { blocks.push((conv(b.abs_time, af.timestamp_scale.max(1)), 2, b)); }
    blocks.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let max_time = blocks.iter().map(|b| b.0).max().unwrap_or(0);

    let mut segment = Vec::new();
    // Info
    let mut info = Vec::new();
    for (id, payload) in &vf.info_children { write_elem(&mut info, *id, payload); }
    write_elem(&mut info, ID_DURATION, &(max_time as f64).to_be_bytes());
    write_elem(&mut segment, ID_INFO, &info);
    // Tracks
    let mut tracks_payload = Vec::new();
    for (num, t) in [(1u64, &vtrack), (2u64, &atrack)] {
        let mut entry = Vec::new();
        write_uint_elem(&mut entry, ID_TRACK_NUMBER, num);
        write_uint_elem(&mut entry, ID_TRACK_UID, num);
        for (id, payload) in &t.entry_children { write_elem(&mut entry, *id, payload); }
        write_elem(&mut tracks_payload, ID_TRACK_ENTRY, &entry);
    }
    write_elem(&mut segment, ID_TRACKS, &tracks_payload);
    // Clusters: مجموعات حتى 5 ثواني (بوحدات scale) وrel timecode داخل i16
    let span_limit = (5_000_000_000u64 / scale) as i64; // 5s
    let mut clusters = 0usize;
    let mut i = 0usize;
    while i < blocks.len() {
        let cluster_ts = blocks[i].0.max(0);
        let mut cluster = Vec::new();
        write_uint_elem(&mut cluster, ID_TIMESTAMP, cluster_ts as u64);
        while i < blocks.len() {
            let rel = blocks[i].0 - cluster_ts;
            if rel > span_limit.min(30_000) { break; }
            let mut payload = vec![0x80 | blocks[i].1]; // track vint 1 byte
            payload.extend_from_slice(&(rel as i16).to_be_bytes());
            payload.extend_from_slice(&blocks[i].2.payload);
            write_elem(&mut cluster, ID_SIMPLE_BLOCK, &payload);
            i += 1;
        }
        write_elem(&mut segment, ID_CLUSTER, &cluster);
        clusters += 1;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&vf.ebml_header);
    write_id(&mut out, ID_SEGMENT);
    write_size(&mut out, segment.len());
    out.extend_from_slice(&segment);
    let report = MuxReport {
        container: "webm",
        video_samples: vtrack.blocks.len(),
        audio_samples: atrack.blocks.len(),
        fragments: clusters,
        bytes: out.len(),
        duration_secs: max_time as f64 * scale as f64 / 1e9,
    };
    Ok((out, report))
}

pub fn probe_webm(d: &[u8]) -> Result<(usize, usize, Vec<u64>), MuxError> {
    let f = parse_webm(d)?;
    Ok((f.tracks.len(), f.tracks.iter().map(|t| t.blocks.len()).sum(),
        f.tracks.iter().map(|t| t.track_type).collect()))
}
