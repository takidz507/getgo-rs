//! Mux فيديو+صوت MP4 بـ Rust صافي (stream-copy / remux، بلا FFmpeg، بلا إعادة ترميز).
//!
//! يدعم مدخلين منفصلين كل واحد فيه track واحد:
//! - fragmented MP4 (ftyp+moov+mvex+moof/mdat) كما يجي من YouTube DASH.
//! - MP4 عادي (moov/stbl بعينات stts/stsz/stsc/stco) — يتحول لfragmented.
//! المخرج: fragmented MP4 (iso6) بـ trackين، fragments متداخلة بترتيب زمن الفك.
//! العينات تُنسخ كما هي (codec data في stsd يبقى من المصدر).
//!
//! حدود صريحة: المدخلان يُقرآن كاملين في الذاكرة؛ track واحد لكل مدخل؛
//! ما كاينش تحويل codec، فزوج vp09+opus يروح لـ mux_webm ماشي هنا.

#[derive(Debug)]
pub struct MuxError(pub String);
impl std::fmt::Display for MuxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "mux: {}", self.0) }
}
impl std::error::Error for MuxError {}
fn err<T>(m: impl Into<String>) -> Result<T, MuxError> { Err(MuxError(m.into())) }

#[derive(Clone, Debug)]
struct Sample { data: Vec<u8>, duration: u32, flags: u32, cto: i64 }
#[derive(Clone, Debug)]
struct Fragment { decode_time: u64, samples: Vec<Sample> }
#[derive(Clone, Debug)]
struct Track {
    handler: [u8; 4],
    timescale: u32,
    tkhd: Vec<u8>,          // box كامل (يُعدّل track_id/duration)
    mdhd: Vec<u8>,          // box كامل (يُعدّل duration)
    hdlr: Vec<u8>,
    minf_head: Vec<u8>,     // vmhd/smhd + dinf كما هي
    stsd: Vec<u8>,
    edts: Option<Vec<u8>>,
    fragments: Vec<Fragment>,
    total_duration: u64,    // بوحدات timescale تاع track
}

// ---------- قراءة boxes ----------
#[derive(Clone, Copy, Debug)]
struct BoxRef { typ: [u8; 4], start: usize, size: usize, header: usize }
impl BoxRef {
    fn payload<'a>(&self, d: &'a [u8]) -> &'a [u8] { &d[self.start + self.header..self.start + self.size] }
    fn whole<'a>(&self, d: &'a [u8]) -> &'a [u8] { &d[self.start..self.start + self.size] }
}
fn boxes(d: &[u8], mut i: usize, end: usize) -> Result<Vec<BoxRef>, MuxError> {
    let mut out = Vec::new();
    while i + 8 <= end {
        let size32 = u32::from_be_bytes(d[i..i + 4].try_into().unwrap()) as usize;
        let typ: [u8; 4] = d[i + 4..i + 8].try_into().unwrap();
        let (size, header) = match size32 {
            1 => {
                if i + 16 > end { return err("truncated largesize box"); }
                (u64::from_be_bytes(d[i + 8..i + 16].try_into().unwrap()) as usize, 16)
            }
            0 => (end - i, 8),
            s => (s, 8),
        };
        if size < header || i + size > end { return err(format!("bad box {:?} size {size}", String::from_utf8_lossy(&typ))); }
        out.push(BoxRef { typ, start: i, size, header });
        i += size;
    }
    Ok(out)
}
fn find<'a>(list: &'a [BoxRef], typ: &[u8; 4]) -> Option<&'a BoxRef> { list.iter().find(|b| &b.typ == typ) }
fn children(d: &[u8], b: &BoxRef) -> Result<Vec<BoxRef>, MuxError> { boxes(d, b.start + b.header, b.start + b.size) }
fn u32be(d: &[u8], off: usize) -> u32 { u32::from_be_bytes(d[off..off + 4].try_into().unwrap_or([0; 4])) }
fn u64be(d: &[u8], off: usize) -> u64 { u64::from_be_bytes(d[off..off + 8].try_into().unwrap_or([0; 8])) }

struct ParsedFile { movie_timescale: u32, mvhd: Vec<u8>, tracks: Vec<Track> }

fn parse_mp4(d: &[u8]) -> Result<ParsedFile, MuxError> {
    let top = boxes(d, 0, d.len())?;
    if find(&top, b"ftyp").is_none() { return err("not an MP4 (no ftyp)"); }
    let moov = find(&top, b"moov").ok_or_else(|| MuxError("no moov".into()))?;
    let moov_kids = children(d, moov)?;
    let mvhd_box = find(&moov_kids, b"mvhd").ok_or_else(|| MuxError("no mvhd".into()))?;
    let mvhd = mvhd_box.whole(d).to_vec();
    let p = mvhd_box.payload(d);
    let movie_timescale = if p[0] == 1 { u32be(p, 20) } else { u32be(p, 12) };
    // trex defaults
    let mut trex: std::collections::HashMap<u32, (u32, u32, u32)> = Default::default();
    if let Some(mvex) = find(&moov_kids, b"mvex") {
        for b in children(d, mvex)? {
            if &b.typ == b"trex" {
                let p = b.payload(d);
                trex.insert(u32be(p, 4), (u32be(p, 12), u32be(p, 16), u32be(p, 20)));
            }
        }
    }
    // fragments لكل track_id
    let mut frags: std::collections::HashMap<u32, Vec<Fragment>> = Default::default();
    for b in &top {
        if &b.typ != b"moof" { continue; }
        for traf in children(d, b)? {
            if &traf.typ != b"traf" { continue; }
            let kids = children(d, &traf)?;
            let tfhd = find(&kids, b"tfhd").ok_or_else(|| MuxError("traf without tfhd".into()))?;
            let p = tfhd.payload(d);
            let flags = u32be(p, 0) & 0x00ff_ffff;
            let track_id = u32be(p, 4);
            let mut off = 8usize;
            let mut base_offset: Option<u64> = None;
            if flags & 0x000001 != 0 { base_offset = Some(u64be(p, off)); off += 8; }
            if flags & 0x000002 != 0 { off += 4; }
            let (mut def_dur, mut def_size, mut def_flags) = trex.get(&track_id).copied().unwrap_or((0, 0, 0));
            if flags & 0x000008 != 0 { def_dur = u32be(p, off); off += 4; }
            if flags & 0x000010 != 0 { def_size = u32be(p, off); off += 4; }
            if flags & 0x000020 != 0 { def_flags = u32be(p, off); }
            let default_base_is_moof = flags & 0x020000 != 0;
            let mut decode_time = 0u64;
            if let Some(tfdt) = find(&kids, b"tfdt") {
                let p = tfdt.payload(d);
                decode_time = if p[0] == 1 { u64be(p, 4) } else { u32be(p, 4) as u64 };
            }
            let mut samples = Vec::new();
            for trun in kids.iter().filter(|k| &k.typ == b"trun") {
                let p = trun.payload(d);
                let version = p[0];
                let tflags = u32be(p, 0) & 0x00ff_ffff;
                let count = u32be(p, 4) as usize;
                let mut off = 8usize;
                let mut data_offset: Option<i64> = None;
                if tflags & 0x000001 != 0 { data_offset = Some(u32be(p, off) as i32 as i64); off += 4; }
                let mut first_flags: Option<u32> = None;
                if tflags & 0x000004 != 0 { first_flags = Some(u32be(p, off)); off += 4; }
                let base: i64 = if default_base_is_moof { b.start as i64 }
                    else if let Some(bo) = base_offset { bo as i64 }
                    else { b.start as i64 };
                let mut pos: i64 = base + data_offset.unwrap_or(0);
                for i in 0..count {
                    let mut dur = def_dur; let mut size = def_size;
                    let mut sflags = if i == 0 { first_flags.unwrap_or(def_flags) } else { def_flags };
                    let mut cto: i64 = 0;
                    if tflags & 0x000100 != 0 { dur = u32be(p, off); off += 4; }
                    if tflags & 0x000200 != 0 { size = u32be(p, off); off += 4; }
                    if tflags & 0x000400 != 0 { sflags = u32be(p, off); off += 4; }
                    if tflags & 0x000800 != 0 {
                        cto = if version == 1 { u32be(p, off) as i32 as i64 } else { u32be(p, off) as i64 };
                        off += 4;
                    }
                    let (s, e) = (pos as usize, pos as usize + size as usize);
                    if pos < 0 || e > d.len() { return err("sample data out of range"); }
                    samples.push(Sample { data: d[s..e].to_vec(), duration: dur, flags: sflags, cto });
                    pos += size as i64;
                }
            }
            if !samples.is_empty() {
                frags.entry(track_id).or_default().push(Fragment { decode_time, samples });
            }
        }
    }

    let mut tracks = Vec::new();
    for trak in moov_kids.iter().filter(|b| &b.typ == b"trak") {
        let kids = children(d, trak)?;
        let tkhd = find(&kids, b"tkhd").ok_or_else(|| MuxError("trak without tkhd".into()))?;
        let tp = tkhd.payload(d);
        let track_id = if tp[0] == 1 { u32be(tp, 20) } else { u32be(tp, 12) };
        let mdia = find(&kids, b"mdia").ok_or_else(|| MuxError("trak without mdia".into()))?;
        let mk = children(d, mdia)?;
        let mdhd = find(&mk, b"mdhd").ok_or_else(|| MuxError("no mdhd".into()))?;
        let mp = mdhd.payload(d);
        let timescale = if mp[0] == 1 { u32be(mp, 20) } else { u32be(mp, 12) };
        let hdlr = find(&mk, b"hdlr").ok_or_else(|| MuxError("no hdlr".into()))?;
        let handler: [u8; 4] = hdlr.payload(d)[8..12].try_into().unwrap();
        let minf = find(&mk, b"minf").ok_or_else(|| MuxError("no minf".into()))?;
        let fk = children(d, minf)?;
        let stbl = find(&fk, b"stbl").ok_or_else(|| MuxError("no stbl".into()))?;
        let sk = children(d, stbl)?;
        let stsd = find(&sk, b"stsd").ok_or_else(|| MuxError("no stsd".into()))?.whole(d).to_vec();
        let mut minf_head = Vec::new();
        for b in &fk { if &b.typ != b"stbl" { minf_head.extend_from_slice(b.whole(d)); } }

        let fragments = if let Some(f) = frags.remove(&track_id) {
            f
        } else {
            regular_fragments(d, &sk, timescale, &handler)?
        };
        if fragments.is_empty() { return err("track has no samples"); }
        let total_duration = fragments.iter()
            .map(|f| f.decode_time + f.samples.iter().map(|s| s.duration as u64).sum::<u64>())
            .max().unwrap_or(0);
        tracks.push(Track {
            handler, timescale,
            tkhd: tkhd.whole(d).to_vec(),
            mdhd: mdhd.whole(d).to_vec(),
            hdlr: hdlr.whole(d).to_vec(),
            minf_head, stsd,
            edts: find(&kids, b"edts").map(|b| b.whole(d).to_vec()),
            fragments, total_duration,
        });
    }
    if tracks.is_empty() { return err("no tracks"); }
    Ok(ParsedFile { movie_timescale: if movie_timescale == 0 { 1000 } else { movie_timescale }, mvhd, tracks })
}

/// MP4 عادي: عينات من stbl (stts/ctts/stsz/stsc/stco|co64/stss) مجمعة في fragments ~1s.
fn regular_fragments(d: &[u8], sk: &[BoxRef], timescale: u32, handler: &[u8; 4]) -> Result<Vec<Fragment>, MuxError> {
    let get = |t: &[u8; 4]| find(sk, t).map(|b| b.payload(d));
    let stsz = get(b"stsz").ok_or_else(|| MuxError("no stsz and no fragments".into()))?;
    let sample_size = u32be(stsz, 4);
    let count = u32be(stsz, 8) as usize;
    if count == 0 { return Ok(vec![]); }
    let sizes: Vec<u32> = (0..count).map(|i| if sample_size != 0 { sample_size } else { u32be(stsz, 12 + i * 4) }).collect();
    let mut durations = vec![0u32; count];
    if let Some(stts) = get(b"stts") {
        let mut idx = 0usize;
        for e in 0..u32be(stts, 4) as usize {
            let (n, delta) = (u32be(stts, 8 + e * 8) as usize, u32be(stts, 12 + e * 8));
            for _ in 0..n { if idx < count { durations[idx] = delta; idx += 1; } }
        }
    }
    let mut ctos = vec![0i64; count];
    if let Some(ctts) = get(b"ctts") {
        let version = ctts[0];
        let mut idx = 0usize;
        for e in 0..u32be(ctts, 4) as usize {
            let (n, off) = (u32be(ctts, 8 + e * 8) as usize, u32be(ctts, 12 + e * 8));
            let off = if version == 1 { off as i32 as i64 } else { off as i64 };
            for _ in 0..n { if idx < count { ctos[idx] = off; idx += 1; } }
        }
    }
    let sync: Option<std::collections::HashSet<u32>> = get(b"stss").map(|stss| {
        (0..u32be(stss, 4) as usize).map(|e| u32be(stss, 8 + e * 4)).collect()
    });
    // chunk offsets + samples per chunk
    let chunk_offsets: Vec<u64> = if let Some(stco) = get(b"stco") {
        (0..u32be(stco, 4) as usize).map(|e| u32be(stco, 8 + e * 4) as u64).collect()
    } else if let Some(co64) = get(b"co64") {
        (0..u32be(co64, 4) as usize).map(|e| u64be(co64, 8 + e * 8)).collect()
    } else { return err("no stco/co64"); };
    let stsc = get(b"stsc").ok_or_else(|| MuxError("no stsc".into()))?;
    let stsc_entries: Vec<(u32, u32)> = (0..u32be(stsc, 4) as usize)
        .map(|e| (u32be(stsc, 8 + e * 12), u32be(stsc, 12 + e * 12))).collect();
    let mut offsets = vec![0u64; count];
    let mut sample_idx = 0usize;
    for (ci, &chunk_off) in chunk_offsets.iter().enumerate() {
        let chunk_no = ci as u32 + 1;
        let per_chunk = stsc_entries.iter().rev()
            .find(|(first, _)| *first <= chunk_no).map(|(_, n)| *n).unwrap_or(1) as usize;
        let mut pos = chunk_off;
        for _ in 0..per_chunk {
            if sample_idx >= count { break; }
            offsets[sample_idx] = pos;
            pos += sizes[sample_idx] as u64;
            sample_idx += 1;
        }
    }
    if sample_idx < count { return err("stsc/stco do not cover all samples"); }
    let is_video = handler == b"vide";
    let mut fragments = Vec::new();
    let mut cur: Vec<Sample> = Vec::new();
    let mut cur_start = 0u64;
    let mut t = 0u64;
    for i in 0..count {
        let (s, e) = (offsets[i] as usize, offsets[i] as usize + sizes[i] as usize);
        if e > d.len() { return err("regular sample out of range"); }
        let is_sync = sync.as_ref().map(|set| set.contains(&(i as u32 + 1))).unwrap_or(true);
        let flags = if !is_video || is_sync { 0x0200_0000 } else { 0x0101_0000 };
        if cur.is_empty() { cur_start = t; }
        cur.push(Sample { data: d[s..e].to_vec(), duration: durations[i], flags, cto: ctos[i] });
        t += durations[i] as u64;
        if t - cur_start >= timescale as u64 || cur.len() >= 200 {
            fragments.push(Fragment { decode_time: cur_start, samples: std::mem::take(&mut cur) });
        }
    }
    if !cur.is_empty() { fragments.push(Fragment { decode_time: cur_start, samples: cur }); }
    Ok(fragments)
}

// ---------- كتابة boxes ----------
fn bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(typ);
    out.extend_from_slice(payload);
    out
}
fn full_box(typ: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut p = vec![version, (flags >> 16) as u8, (flags >> 8) as u8, flags as u8];
    p.extend_from_slice(body);
    bx(typ, &p)
}

fn patch_tkhd(tkhd: &[u8], new_id: u32, duration_movie_ts: u64) -> Vec<u8> {
    let mut out = tkhd.to_vec();
    let version = out[8];
    if version == 1 {
        out[8 + 4 + 16..8 + 4 + 20].copy_from_slice(&new_id.to_be_bytes());
        out[8 + 4 + 24..8 + 4 + 32].copy_from_slice(&duration_movie_ts.to_be_bytes());
    } else {
        out[8 + 4 + 8..8 + 4 + 12].copy_from_slice(&new_id.to_be_bytes());
        out[8 + 4 + 16..8 + 4 + 20].copy_from_slice(&(duration_movie_ts as u32).to_be_bytes());
    }
    // enabled | in_movie | in_preview
    out[11] = 0x07;
    out
}
fn patch_mdhd(mdhd: &[u8], duration: u64) -> Vec<u8> {
    let mut out = mdhd.to_vec();
    if out[8] == 1 {
        out[8 + 4 + 20..8 + 4 + 28].copy_from_slice(&duration.to_be_bytes());
    } else {
        out[8 + 4 + 12..8 + 4 + 16].copy_from_slice(&(duration as u32).to_be_bytes());
    }
    out
}
fn patch_mvhd(mvhd: &[u8], duration_movie_ts: u64) -> Vec<u8> {
    let mut out = mvhd.to_vec();
    if out[8] == 1 {
        out[8 + 4 + 20..8 + 4 + 28].copy_from_slice(&duration_movie_ts.to_be_bytes());
    } else {
        out[8 + 4 + 12..8 + 4 + 16].copy_from_slice(&(duration_movie_ts as u32).to_be_bytes());
    }
    out
}

fn empty_stbl(stsd: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(stsd);
    p.extend_from_slice(&full_box(b"stts", 0, 0, &0u32.to_be_bytes()));
    p.extend_from_slice(&full_box(b"stsc", 0, 0, &0u32.to_be_bytes()));
    let mut stsz = Vec::new();
    stsz.extend_from_slice(&0u32.to_be_bytes());
    stsz.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&full_box(b"stsz", 0, 0, &stsz));
    p.extend_from_slice(&full_box(b"stco", 0, 0, &0u32.to_be_bytes()));
    bx(b"stbl", &p)
}

#[derive(Debug, Clone, PartialEq)]
pub struct MuxReport {
    pub container: &'static str,
    pub video_samples: usize,
    pub audio_samples: usize,
    pub fragments: usize,
    pub bytes: usize,
    pub duration_secs: f64,
}

/// دمج ملف فيديو (track فيديو) + ملف صوت (track صوت) في fragmented MP4 واحد.
pub fn mux_mp4(video: &[u8], audio: &[u8]) -> Result<(Vec<u8>, MuxReport), MuxError> {
    let vf = parse_mp4(video)?;
    let af = parse_mp4(audio)?;
    let vtrack = vf.tracks.iter().find(|t| &t.handler == b"vide")
        .ok_or_else(|| MuxError("video input has no vide track".into()))?.clone();
    let atrack = af.tracks.iter().find(|t| &t.handler == b"soun")
        .ok_or_else(|| MuxError("audio input has no soun track".into()))?.clone();
    let movie_ts = vf.movie_timescale;
    let tracks = [(1u32, &vtrack), (2u32, &atrack)];
    let dur_movie = |t: &Track| (t.total_duration as u128 * movie_ts as u128 / t.timescale.max(1) as u128) as u64;
    let max_dur_movie = tracks.iter().map(|(_, t)| dur_movie(t)).max().unwrap_or(0);

    let mut out = Vec::new();
    // ftyp
    let mut ftyp = Vec::new();
    ftyp.extend_from_slice(b"isom");
    ftyp.extend_from_slice(&0x200u32.to_be_bytes());
    for brand in [b"isom", b"iso6", b"avc1", b"mp41", b"dash"] { ftyp.extend_from_slice(brand); }
    out.extend_from_slice(&bx(b"ftyp", &ftyp));
    // moov
    let mut moov = Vec::new();
    moov.extend_from_slice(&patch_mvhd(&vf.mvhd, max_dur_movie));
    for (id, t) in &tracks {
        let mut trak = Vec::new();
        trak.extend_from_slice(&patch_tkhd(&t.tkhd, *id, dur_movie(t)));
        if let Some(edts) = &t.edts { trak.extend_from_slice(edts); }
        let mut mdia = Vec::new();
        mdia.extend_from_slice(&patch_mdhd(&t.mdhd, t.total_duration));
        mdia.extend_from_slice(&t.hdlr);
        let mut minf = Vec::new();
        minf.extend_from_slice(&t.minf_head);
        minf.extend_from_slice(&empty_stbl(&t.stsd));
        mdia.extend_from_slice(&bx(b"minf", &minf));
        trak.extend_from_slice(&bx(b"mdia", &mdia));
        moov.extend_from_slice(&bx(b"trak", &trak));
    }
    let mut mvex = Vec::new();
    mvex.extend_from_slice(&full_box(b"mehd", 1, 0, &max_dur_movie.to_be_bytes()));
    for (id, _) in &tracks {
        let mut trex = Vec::new();
        trex.extend_from_slice(&id.to_be_bytes());
        trex.extend_from_slice(&1u32.to_be_bytes()); // sample description index
        trex.extend_from_slice(&0u32.to_be_bytes()); // default duration
        trex.extend_from_slice(&0u32.to_be_bytes()); // default size
        trex.extend_from_slice(&0u32.to_be_bytes()); // default flags
        mvex.extend_from_slice(&full_box(b"trex", 0, 0, &trex));
    }
    moov.extend_from_slice(&bx(b"mvex", &mvex));
    out.extend_from_slice(&bx(b"moov", &moov));

    // fragments متداخلة بزمن الفك (مقارنة كسرية دقيقة بـ u128)
    let mut all: Vec<(u32, &Track, &Fragment)> = Vec::new();
    for (id, t) in &tracks {
        for f in &t.fragments { all.push((*id, t, f)); }
    }
    all.sort_by(|a, b| {
        let lhs = a.2.decode_time as u128 * b.1.timescale as u128;
        let rhs = b.2.decode_time as u128 * a.1.timescale as u128;
        lhs.cmp(&rhs).then(a.0.cmp(&b.0))
    });
    let mut seq = 1u32;
    for (id, _t, frag) in &all {
        // moof: mfhd + traf(tfhd, tfdt, trun)
        let has_neg_cto = frag.samples.iter().any(|s| s.cto < 0);
        let trun_version = if has_neg_cto { 1 } else { 0 };
        // حجم moof معروف قبل كتابة data-offset: 8 + mfhd(16) + traf(...)
        let trun_payload_len = 4 + 4 + 4 + frag.samples.len() * 16;
        let trun_len = 8 + trun_payload_len;
        let traf_len = 8 + (8 + 8) + (8 + 12) + trun_len; // tfhd full+id, tfdt v1
        let moof_len = 8 + 16 + traf_len;
        let data_offset = (moof_len + 8) as i32; // + mdat header
        let mut trun = Vec::new();
        trun.extend_from_slice(&(frag.samples.len() as u32).to_be_bytes());
        trun.extend_from_slice(&data_offset.to_be_bytes());
        for s in &frag.samples {
            trun.extend_from_slice(&s.duration.to_be_bytes());
            trun.extend_from_slice(&(s.data.len() as u32).to_be_bytes());
            trun.extend_from_slice(&s.flags.to_be_bytes());
            trun.extend_from_slice(&(s.cto as i32).to_be_bytes());
        }
        let trun_flags = 0x000001 | 0x000100 | 0x000200 | 0x000400 | 0x000800;
        let mut traf = Vec::new();
        traf.extend_from_slice(&full_box(b"tfhd", 0, 0x020000, &id.to_be_bytes()));
        traf.extend_from_slice(&full_box(b"tfdt", 1, 0, &frag.decode_time.to_be_bytes()));
        traf.extend_from_slice(&full_box(b"trun", trun_version, trun_flags, &trun));
        let mut moof = Vec::new();
        moof.extend_from_slice(&full_box(b"mfhd", 0, 0, &seq.to_be_bytes()));
        moof.extend_from_slice(&bx(b"traf", &traf));
        let moof_box = bx(b"moof", &moof);
        debug_assert_eq!(moof_box.len(), moof_len);
        out.extend_from_slice(&moof_box);
        let mdat_len: usize = frag.samples.iter().map(|s| s.data.len()).sum();
        out.extend_from_slice(&((8 + mdat_len) as u32).to_be_bytes());
        out.extend_from_slice(b"mdat");
        for s in &frag.samples { out.extend_from_slice(&s.data); }
        seq += 1;
    }
    let report = MuxReport {
        container: "mp4",
        video_samples: vtrack.fragments.iter().map(|f| f.samples.len()).sum(),
        audio_samples: atrack.fragments.iter().map(|f| f.samples.len()).sum(),
        fragments: all.len(),
        bytes: out.len(),
        duration_secs: max_dur_movie as f64 / movie_ts as f64,
    };
    Ok((out, report))
}

/// فحص سريع لبنية MP4 مدمج: عدد tracks وfragments (للاختبارات/doctor).
pub fn probe_mp4(d: &[u8]) -> Result<(usize, usize, Vec<String>), MuxError> {
    let f = parse_mp4(d)?;
    let handlers = f.tracks.iter().map(|t| String::from_utf8_lossy(&t.handler).to_string()).collect();
    Ok((f.tracks.len(), f.tracks.iter().map(|t| t.fragments.len()).sum(), handlers))
}
