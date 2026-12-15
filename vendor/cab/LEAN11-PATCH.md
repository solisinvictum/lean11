cab 0.6.0 (crates.io, MIT) with one change for lean11: `Cabinet::read_folder`, `FolderReader`,
`FileEntry::folder_index` and `FileEntry::uncompressed_offset` are public, so a solid folder can be
extracted in one pass (reading files one by one decompresses the folder from its start every time).
