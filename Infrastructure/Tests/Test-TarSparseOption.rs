use std::{
    cell::Cell,
    io::{self, Cursor, Read, Write},
    rc::Rc,
};
struct Counted {
    bytes: Cursor<Vec<u8>>,
    reads: Rc<Cell<usize>>,
}
impl Read for Counted {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.reads.set(self.reads.get() + 1);
        self.bytes.read(out)
    }
}
fn sparse(extended: bool) -> Vec<u8> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::new(b'S'));
    header.set_size(0);
    header.set_mode(0o644);
    header.set_path("sparse").unwrap();
    let gnu = header.as_gnu_mut().unwrap();
    gnu.set_is_extended(extended);
    if extended {
        gnu.set_real_size(0);
    } else {
        gnu.sparse[0].set_offset(2);
        gnu.sparse[0].set_length(0);
        gnu.set_real_size(2);
    }
    header.set_cksum();
    let mut data = header.as_bytes().to_vec();
    if !extended {
        data.extend_from_slice(&[0; 1024]);
    }
    data
}
#[test]
fn default_sparse_and_explicit_reenable_keep_original_behavior() {
    for mode in [0, 1] {
        let mut archive = tar::Archive::new(Cursor::new(sparse(false)));
        if mode == 1 {
            archive.set_allow_sparse(false);
            archive.set_allow_sparse(true);
        }
        let mut entries = archive.entries().unwrap();
        let mut entry = entries.next().unwrap().unwrap();
        assert!(entry.header().entry_type().is_gnu_sparse());
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        assert_eq!(data, [0, 0]);
    }
}
#[test]
fn opt_out_refuses_before_any_extended_sparse_read() {
    let reads = Rc::new(Cell::new(0));
    let reader = Counted {
        bytes: Cursor::new(sparse(true)),
        reads: reads.clone(),
    };
    let mut archive = tar::Archive::new(reader);
    archive.set_allow_sparse(false);
    let error = archive.entries().unwrap().next().unwrap().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(error.get_ref().unwrap().is::<tar::SparseEntriesDisabled>());
    assert_eq!(reads.get(), 1);
    let mut original = tar::Archive::new(Cursor::new(sparse(true)));
    let old_error = original.entries().unwrap().next().unwrap().err().unwrap();
    assert!(!old_error
        .get_ref()
        .is_some_and(|e| e.is::<tar::SparseEntriesDisabled>()));
}
fn regular(pax_size: bool) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    if pax_size {
        builder
            .append_pax_extensions([
                ("size", b"600".as_slice()),
                ("path", b"override".as_slice()),
            ])
            .unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_path("ignored").unwrap();
        header.set_cksum();
        builder.get_mut().write_all(header.as_bytes()).unwrap();
        builder.get_mut().extend_from_slice(&[b'x'; 600]);
        builder.get_mut().extend_from_slice(&[0; 424]);
    } else {
        builder
            .append_pax_extensions([("comment", b"same".as_slice())])
            .unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(7);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, "n".repeat(200), b"payload".as_slice())
            .unwrap();
    }
    builder.into_inner().unwrap()
}
#[test]
fn regular_gnu_longname_pax_and_size_override_are_identical() {
    for pax_size in [false, true] {
        let source = regular(pax_size);
        let mut outputs = Vec::new();
        for enabled in [true, false] {
            let mut archive = tar::Archive::new(Cursor::new(source.clone()));
            archive.set_allow_sparse(enabled);
            let mut entries = archive.entries().unwrap();
            let mut entry = entries.next().unwrap().unwrap();
            let path = entry.path_bytes().into_owned();
            let size = entry.size();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            outputs.push((path, size, data));
            assert!(entries.next().is_none());
        }
        assert_eq!(outputs[0], outputs[1]);
        if pax_size {
            assert_eq!(outputs[0], (b"override".to_vec(), 600, vec![b'x'; 600]));
        } else {
            assert_eq!(outputs[0], (vec![b'n'; 200], 7, b"payload".to_vec()));
        }
    }
}
#[test]
fn raw_iteration_keeps_its_nonexpanding_entry_view() {
    for enabled in [false, true] {
        let mut archive = tar::Archive::new(Cursor::new(sparse(false)));
        archive.set_allow_sparse(enabled);
        let mut entries = archive.entries().unwrap().raw(true);
        let entry = entries.next().unwrap().unwrap();
        assert!(entry.header().entry_type().is_gnu_sparse());
        assert_eq!(entry.size(), 0);
    }
}
