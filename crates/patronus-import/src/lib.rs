//! Reading another router's configuration into the Patronus store. One code for the web page
//! (`POST /api/system/config/import-xml`) and the command line (`patronus import ...`):
//! the plan (what would be written and what is skipped, with the reason), the report, the diff
//! against the live store and the store writes. What differs is only how the result is put live:
//! the web service applies it as a configuration generation, the command line through `apply`.

pub mod import_uci;
pub mod import_xml;
