//! Independent witnesses for a single owned editor document.
use crate::{
    Fault, Result,
    frame::{self, Frame},
    require,
    vision::Raster,
};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub struct Document {
    dir: File,
    path: PathBuf,
    pub expected: String,
    pub saved: Option<Value>,
}

fn identity(m: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
impl Document {
    pub fn new(output: &Path, seed: &str) -> Result<Self> {
        let path = output
            .parent()
            .ok_or_else(|| Fault::refuse("invalid_document"))?;
        require(
            output.file_name().is_some_and(|s| s == "note.txt") && path.canonicalize()? == path,
            "foreign_document",
        )?;
        let dir = File::from(
            rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(Fault::runtime)?,
        );
        let doc = Self {
            dir,
            path: path.into(),
            expected: seed.into(),
            saved: None,
        };
        require(doc.read()?.0 == seed.as_bytes(), "seed_mismatch")?;
        Ok(doc)
    }
    pub fn read(&self) -> Result<(Vec<u8>, Value)> {
        let d = self.dir.metadata()?;
        let check_dir = || -> Result<()> {
            let p = fs::symlink_metadata(&self.path)?;
            require(
                p.is_dir()
                    && (p.dev(), p.ino()) == (d.dev(), d.ino())
                    && d.uid() == rustix::process::getuid().as_raw()
                    && d.mode() & 0o077 == 0,
                "foreign_document_directory",
            )
        };
        check_dir()?;
        let mut f = File::from(
            openat(
                &self.dir,
                "note.txt",
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(Fault::runtime)?,
        );
        let m = f.metadata()?;
        require(
            m.is_file() && m.uid() == d.uid() && m.nlink() <= 1 && m.len() <= 8192,
            "foreign_document",
        )?;
        let mut bytes = Vec::new();
        (&mut f).take(8193).read_to_end(&mut bytes)?;
        let last = f.metadata()?;
        let p = statat(&self.dir, "note.txt", AtFlags::SYMLINK_NOFOLLOW).map_err(Fault::runtime)?;
        check_dir()?;
        require(
            last.nlink() <= 1
                && FileType::from_raw_mode(p.st_mode) == FileType::RegularFile
                && p.st_uid == d.uid()
                && p.st_nlink == 1
                && (0..=8192).contains(&p.st_size),
            "foreign_document",
        )?;
        require(
            m.nlink() == 1
                && last.nlink() == 1
                && identity(&m) == identity(&last)
                && (p.st_dev, p.st_ino) == (m.dev(), m.ino())
                && p.st_size as u64 == m.len()
                && (p.st_mtime, p.st_mtime_nsec as i64) == (m.mtime(), m.mtime_nsec())
                && (p.st_ctime, p.st_ctime_nsec as i64) == (m.ctime(), m.ctime_nsec())
                && bytes.len() as u64 == m.len(),
            "unstable_document",
        )?;
        let proof = json!({"source":"note.txt","directory_dev":d.dev(),"directory_ino":d.ino(),"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"size":bytes.len(),"mtime":[m.mtime(),m.mtime_nsec()],"ctime":[m.ctime(),m.ctime_nsec()],"sha256":frame::digest(&bytes)});
        Ok((bytes, proof))
    }
    pub fn buffer(frame: &Frame, rgb: &[u8], expected: &str) -> Result<Value> {
        // Exclude the title, gutter and status bar of the owned Gedit surface.
        let (width, height) = (usize::from(frame.width), usize::from(frame.height));
        if width <= 39 || height <= 90 {
            return Err(Fault::refuse("editor_region"));
        }
        let area = (32, 48, width - 39, height - 90);
        let text = Raster::new(frame, rgb)?.crop(Some(area))?.ocr()?;
        require(text == expected.trim_end_matches('\n'), "buffer_mismatch")?;
        Ok(
            json!({"source":"frame.ocr","crop":area,"text":text,"frame_id":frame.frame_id,"sequence":frame.sequence,"geometry_epoch":frame.geometry_epoch,"sha256":frame.sha256}),
        )
    }
}
