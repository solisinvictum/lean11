cab 0.6.0 (crates.io, MIT) with one change for lean11: `Cabinet::read_folder`, `FolderReader`,
`FileEntry::folder_index` and `FileEntry::uncompressed_offset` are public, so a solid folder can be
extracted in one pass (reading files one by one decompresses the folder from its start every time).

Second change (found by fuzzing, lean11 fuzz target `cab`): `FolderReader::seek_to_uncompressed_offset`
returns `InvalidData` for an offset past the folder's last data block, and `Read` for a block that decompressed
to less than its header claims, instead of panicking on an index out of
bounds (a file entry whose offset lies beyond its folder).
