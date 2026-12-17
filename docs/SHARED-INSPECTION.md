Ultra reuses these unmodified Apache-2.0 files from sub-north/sub-nano-cpp e2a570ca5883da30d11f24757bc2af2c20c86c8b. This expands Inspect formats; no command count increase and no donor binary comparison. Standalone Unrestricted remains PE-only by design.

- `subnano/cpp/ar_listing.hpp`: SHA256 `5118679cc3adc49a440950ed4a9cbd5921c75ef664004145c3aafd76a949907e`
- `subnano/cpp/elf_listing.hpp`: SHA256 `ccaa543caf3db1ad6f0d0bfeed67a8e2d2618a083fb58eb180f3d16e674cbc56`
- `tests/elf.py`: SHA256 `9f8ec779a9a13c0636d3b0c141531248d8dcd923de1e6e7e2403f89b36ebfbbb`
- `tests/static_archive.py`: SHA256 `20f2eac0242e0f10cf57483460b8c3fd5ad5c1b6a450f28e9ed41ce11be8b6cc`

PE address mapping and typed export scanner reused verbatim from sub-north/sub-nano-cpp 614790f (Apache-2.0). Both C++-backed modes share the bounded reader. Full upstream snapshot lookup and structured export JSON remain unexposed.

- `subnano/cpp/pe_address_map.hpp`: SHA256 `1ce866f6d37dd26f37a5b7352d5fc4c79bfae0b4f31a013203bab544252c38f2`
- `subnano/cpp/pe_exports.hpp`: SHA256 `6512828b01aaa12998ebb910b313802e361bc39160fff73b57b7676b3a49aee4`
