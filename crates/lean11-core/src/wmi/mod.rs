//! Offline WMI (CIM) repository servicing as the servicing stack's MOF installer does it
//! (mofinstall.dll -> mofd.dll -> wbemcore/fastprox/repdrvfs of the servicing stack):
//! - [`object`]: byte format of stored class definitions, instances and references (fastprox),
//!   docs/re/wmi-objects.md, model scripts/re/wmiobj.py.
//! - [`repo`]: the repository files OBJECTS.DATA, INDEX.BTR, MAPPING1-3.MAP and the write path of
//!   repdrvfs.dll, docs/re/wmi-repository-writer.md, model scripts/re/wmi_repwrite.py.
//! - [`mof`]: the MOF compiler (mofd.dll semantics), model scripts/re/mofc.py.
//! - [`install`]: the offline MOF installer that compiles MOF files into a repository.
//! - [`order`]: the order in which the MOF installer takes the queued files.
pub mod install;
pub mod mof;
pub mod object;
pub mod order;
pub mod repo;
