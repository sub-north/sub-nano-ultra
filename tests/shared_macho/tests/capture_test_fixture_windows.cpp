// Test-only Windows companion to the Linux native capture feasibility gate.
#include "../src/snapshot_windows.hpp"
#include <aclapi.h>
#include <sddl.h>
#include <iostream>
#include <memory>

using namespace snapshot::win;
namespace {
constexpr uint64_t bound=16*1024*1024;
struct FreeLocal { void operator()(void* p) const { if (p) LocalFree(p); } };
using LocalPtr=std::unique_ptr<void,FreeLocal>;

std::vector<unsigned char> current_identity() {
    HANDLE token=nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))
        throw std::runtime_error("capture token unavailable");
    Handle hold(token);
    DWORD length=0;
    GetTokenInformation(token,TokenUser,nullptr,0,&length);
    if (!length) throw std::runtime_error("capture SID unavailable");
    std::vector<unsigned char> data(length);
    if (!GetTokenInformation(token,TokenUser,data.data(),length,&length))
        throw std::runtime_error("capture SID unavailable");
    return data;
}
Handle private_store(const std::filesystem::path& path,PSID user) {
    LPWSTR sid=nullptr;
    if (!ConvertSidToStringSidW(user,&sid)) throw std::runtime_error("capture SID invalid");
    LocalPtr sid_hold(sid);
    const std::wstring policy=std::wstring(L"O:")+sid+L"D:P(A;OICI;FA;;;"+sid+L")";
    PSECURITY_DESCRIPTOR desc=nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(policy.c_str(),SDDL_REVISION_1,&desc,nullptr))
        throw std::runtime_error("capture ACL unavailable");
    LocalPtr desc_hold(desc);
    SECURITY_ATTRIBUTES attrs{sizeof(SECURITY_ATTRIBUTES),desc,FALSE};
    if (!CreateDirectoryW(path.c_str(),&attrs) && GetLastError()!=ERROR_ALREADY_EXISTS)
        throw std::runtime_error("capture private store unavailable");
    auto guard=open_plain(path,true,true);
    PSID owner=nullptr;
    PACL list=nullptr;
    PSECURITY_DESCRIPTOR actual=nullptr;
    const DWORD info=GetSecurityInfo(guard.get(),SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
                                     &owner,nullptr,&list,nullptr,&actual);
    LocalPtr actual_hold(actual);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision=0;
    void* ptr=nullptr;
    if (info!=ERROR_SUCCESS || !owner || !EqualSid(owner,user) || !list || list->AceCount!=1 ||
        !GetSecurityDescriptorControl(actual,&control,&revision) || !(control&SE_DACL_PROTECTED) ||
        !GetAce(list,0,&ptr))
        throw std::runtime_error("capture store must have a private owner-only DACL");
    const auto ace=static_cast<const ACCESS_ALLOWED_ACE*>(ptr);
    if (ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE || ace->Mask!=FILE_ALL_ACCESS ||
        (ace->Header.AceFlags&(OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE))!=(OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE) ||
        !EqualSid(const_cast<DWORD*>(&ace->SidStart),user))
        throw std::runtime_error("capture store must have a private owner-only DACL");
    return guard;
}
bool rename_new(HANDLE draft,const std::filesystem::path& destination) {
    const auto& name=destination.native();
    const auto bytes=name.size()*sizeof(wchar_t);
    std::vector<unsigned char> storage(sizeof(FILE_RENAME_INFO)+bytes);
    auto info=reinterpret_cast<FILE_RENAME_INFO*>(storage.data());
    info->ReplaceIfExists=FALSE;
    info->RootDirectory=nullptr;
    info->FileNameLength=static_cast<DWORD>(bytes);
    std::memcpy(info->FileName,name.data(),bytes);
    if (SetFileInformationByHandle(draft,FileRenameInfo,info,static_cast<DWORD>(storage.size()))) return true;
    const DWORD error=GetLastError();
    if (error==ERROR_ALREADY_EXISTS || error==ERROR_FILE_EXISTS || error==ERROR_ACCESS_DENIED) return false;
    throw std::runtime_error("snapshot no-replace rename failed: "+std::to_string(error));
}
void publish(const std::filesystem::path& root,const snapshot::Id& id,const std::vector<uint8_t>& bytes,
             PSID identity) {
    auto container=private_store(root,identity);
    { // Create anchored store structure, refusing redirects at each level.
        auto objects=private_store(root/"objects",identity);
        auto shard=private_store(root/"objects"/id.hex().substr(0,2),identity);
        auto object=private_store(root/"objects"/id.hex().substr(0,2)/id.hex(),identity);
    }
    bool found=false;
    try { resolve(root,id,bound); found=true; }
    catch (const std::runtime_error& e) {
        if (!std::string_view(e.what()).starts_with("no verified input snapshot")) throw;
    }
    if (found) return;
    auto object=open_object(root,id,true);
    const auto pid=std::to_wstring(GetCurrentProcessId());
    Handle draft(CreateFileW((object.path/(L".pending-"+pid)).c_str(),
                            GENERIC_WRITE|FILE_READ_ATTRIBUTES|DELETE,0,nullptr,CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if (!draft.valid()) throw std::runtime_error("could not create private draft");
    bool committed=false;
    struct Cleanup {
        HANDLE file;
        bool& committed;
        ~Cleanup() {
            if (!committed) {
                FILE_BASIC_INFO plain{};
                plain.FileAttributes=FILE_ATTRIBUTE_NORMAL;
                SetFileInformationByHandle(file,FileBasicInfo,&plain,sizeof plain);
                FILE_DISPOSITION_INFO dispose{TRUE};
                SetFileInformationByHandle(file,FileDispositionInfo,&dispose,sizeof dispose);
            }
        }
    } cleanup{draft.get(),committed};
    DWORD written=0;
    if (!WriteFile(draft.get(),bytes.data(),static_cast<DWORD>(bytes.size()),&written,nullptr)
        || written!=bytes.size() || !FlushFileBuffers(draft.get()))
        throw std::runtime_error("capture write failed");
    FILE_BASIC_INFO readonly{};
    readonly.FileAttributes=FILE_ATTRIBUTE_READONLY;
    if (!SetFileInformationByHandle(draft.get(),FileBasicInfo,&readonly,sizeof readonly))
        throw std::runtime_error("capture readonly seal failed");
    // The Win32 API rejected its relative RootDirectory form on this runner.
    // Use its documented fully-qualified form, with ALL guarded ancestor
    // handles and the ACL checked, and never overwrite the destination.
    // Publication guards permit directory writes (rename requires it) but
    // still prohibit delete/rename of guarded ancestors. The object tree is
    // owner-only; this is not an untrusted/multi-user destination resolver.
    if (rename_new(draft.get(),object.path/L"input.bin")) { committed=true; return; }
    // Existing canonical content must never be changed. Retry only as a new
    // name within the same already-held private directory.
    if (!rename_new(draft.get(),object.path/(L"input-"+pid+L".bin")))
        throw std::runtime_error("snapshot no-replace repair refused");
    committed=true;
}
void capture(const std::filesystem::path& test_root) {
    auto outer=guard_directory(test_root,true);
    auto data=current_identity();
    auto sid=reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid;
    auto input=open_plain(outer.path/"fixture.dll",false);
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(input.get(),&size) || size.QuadPart<64 || uint64_t(size.QuadPart)>bound)
        throw std::runtime_error("expected bounded PE fixture");
    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart));
    DWORD read=0;
    if (!ReadFile(input.get(),bytes.data(),static_cast<DWORD>(bytes.size()),&read,nullptr) ||
        read!=bytes.size() || bytes[0]!='M' || bytes[1]!='Z')
        throw std::runtime_error("could not read bounded PE fixture");
    const auto id=snapshot::Id::parse(sha256(bytes));
    publish(outer.path/"capture-store",id,bytes,sid);
    std::cout<<id.hex()<<'\n';
}
}
#ifndef SUBNANO_CAPTURE_LIBRARY
int wmain(int argc,wchar_t** argv) {
    if (argc!=2) return 2;
    try { capture(argv[1]); }
    catch (const std::exception& e) { std::cerr<<e.what()<<'\n'; return 1; }
}
#endif
