//! Itanium names and the text GNU `c++filt` (binutils 2.42) prints for each.
//!
//! The pairs were made by running `c++filt` over symbols of libstdc++,
//! libc++, LLVM and Qt libraries and of a test translation unit built with
//! g++ and clang++, and over names written by hand for the constructs those
//! do not hold. They are kept here so the test needs no tool. The names
//! cover nested names, templates and parameter packs, substitutions,
//! operators and conversion operators, constructor and destructor variants,
//! lambdas and unnamed types, ABI tags, local names, pointers to functions
//! and to members, cv- and ref-qualified members, the special names
//! (vtables, typeinfo, thunks, guard variables, TLS functions), compiler
//! clone suffixes and `@plt` and symbol-version suffixes.

use super::{MAX_DEMANGLED_BYTES, demangle, demangle_name_only, split_version};

/// The whole text of an Itanium symbol as `c++filt` prints it, parameter
/// types included, with an `@plt` or version suffix kept after it.
fn demangle_signature(name: &str) -> Option<String> {
    if !name.starts_with("_Z") {
        return None;
    }
    let (mangled, suffix) = split_version(name);
    let symbol = crate::classes::demangle::itanium_symbol(mangled)?;
    Some(format!("{}{suffix}", symbol.text))
}
use crate::classes::demangle::MAX_OUTPUT_BYTES;

/// `(mangled, c++filt's text)`.
pub(crate) const PAIRS: &[(&str, &str)] = &[
    ("_ZN4llvm4dbgsEv", "llvm::dbgs()"),
    ("_ZN4llvm4errsEv", "llvm::errs()"),
    ("_ZN4llvm4outsEv", "llvm::outs()"),
    ("_ZN4llvm3MD5C1Ev", "llvm::MD5::MD5()"),
    ("_ZN4llvm3MD5C2Ev", "llvm::MD5::MD5()"),
    ("_ZN4llvm5fdbgsEv", "llvm::fdbgs()"),
    ("_ZN4llvm4SHA13padEv", "llvm::SHA1::pad()"),
    ("_ZN6icu_744CStrD1Ev", "icu_74::CStr::~CStr()"),
    ("_ZN6icu_744CStrD2Ev", "icu_74::CStr::~CStr()"),
    ("_ZN6icu_744IDNAD0Ev", "icu_74::IDNA::~IDNA()"),
    (
        "_Z11getNextNodePKN4llvm11InstructionE",
        "getNextNode(llvm::Instruction const*)",
    ),
    (
        "_Z14getInlinableCSRN4llvm11InstructionE",
        "getInlinableCS(llvm::Instruction&)",
    ),
    (
        "_Z18isImportDescriptorN4llvm9StringRefE",
        "isImportDescriptor(llvm::StringRef)",
    ),
    (
        "_Z23isOldDbgFormatIntrinsicN4llvm9StringRefE",
        "isOldDbgFormatIntrinsic(llvm::StringRef)",
    ),
    (
        "_Z10getAddressPKN4llvm20DbgVariableIntrinsicE",
        "getAddress(llvm::DbgVariableIntrinsic const*)",
    ),
    (
        "_Z13lookupFMVByIDN4llvm7AArch6411ArchExtKindE",
        "lookupFMVByID(llvm::AArch64::ArchExtKind)",
    ),
    ("_ZN2ns5inner4TmplIiE5sdataE", "ns::inner::Tmpl<int>::sdata"),
    (
        "_ZN4llvm2cl6parserIbE6anchorEv",
        "llvm::cl::parser<bool>::anchor()",
    ),
    (
        "_ZN4llvm2cl6parserIcE6anchorEv",
        "llvm::cl::parser<char>::anchor()",
    ),
    (
        "_ZN4llvm2cl6parserIdE6anchorEv",
        "llvm::cl::parser<double>::anchor()",
    ),
    (
        "_ZN4llvm2cl6parserIfE6anchorEv",
        "llvm::cl::parser<float>::anchor()",
    ),
    (
        "_ZN4llvm2cl6parserIiE6anchorEv",
        "llvm::cl::parser<int>::anchor()",
    ),
    (
        "_ZN2ns5inner8variadicIJEEEiDpOT_",
        "int ns::inner::variadic<>()",
    ),
    (
        "_ZNSt6threadC2IZ7use_allvE3$_1JEvEEOT_DpOT0_",
        "std::thread::thread<use_all()::$_1, , void>(use_all()::$_1&&)",
    ),
    (
        "_ZNSt6threadC1IZ7use_allvEUlvE_JEvEEOT_DpOT0_",
        "std::thread::thread<use_all()::{lambda()#1}, , void>(use_all()::{lambda()#1}&&)",
    ),
    (
        "_ZNSt6threadC2IZ7use_allvEUlvE_JEvEEOT_DpOT0_",
        "std::thread::thread<use_all()::{lambda()#1}, , void>(use_all()::{lambda()#1}&&)",
    ),
    (
        "_ZNSt11_Tuple_implILm1EJcdEEC2IcJdEvEEOT_DpOT0_",
        "std::_Tuple_impl<1ul, char, double>::_Tuple_impl<char, double, void>(char&&, double&&)",
    ),
    (
        "_ZN4llvm12hash_combineIJbjEEENS_9hash_codeEDpRKT_",
        "llvm::hash_code llvm::hash_combine<bool, unsigned int>(bool const&, unsigned int const&)",
    ),
    ("_ZTIN4llvm5MCJITE", "typeinfo for llvm::MCJIT"),
    ("_ZTSN4llvm5MCJITE", "typeinfo name for llvm::MCJIT"),
    ("_ZTVN4llvm5MCJITE", "vtable for llvm::MCJIT"),
    ("_ZN4llvm5MCJITD0Ev", "llvm::MCJIT::~MCJIT()"),
    ("_ZN4llvm5MCJITD1Ev", "llvm::MCJIT::~MCJIT()"),
    ("_ZNK4llvm4SCEV6isZeroEv", "llvm::SCEV::isZero() const"),
    (
        "_ZN4llvm5APInt8tcIsZeroEPKmj",
        "llvm::APInt::tcIsZero(unsigned long const*, unsigned int)",
    ),
    ("_ZdlPvS_", "operator delete(void*, void*)"),
    (
        "_ZNSaIcEC1ERKS_",
        "std::allocator<char>::allocator(std::allocator<char> const&)",
    ),
    (
        "_ZNSaIcEC2ERKS_",
        "std::allocator<char>::allocator(std::allocator<char> const&)",
    ),
    (
        "_ZNSaIwEC1ERKS_",
        "std::allocator<wchar_t>::allocator(std::allocator<wchar_t> const&)",
    ),
    ("_ZSt4__lgIlET_S0_", "long std::__lg<long>(long)"),
    ("_ZN4llvm5RegexC1EOS0_", "llvm::Regex::Regex(llvm::Regex&&)"),
    ("_ZN4llvm5RegexC2EOS0_", "llvm::Regex::Regex(llvm::Regex&&)"),
    ("_ZN6icu_743LSRC1EOS0_", "icu_74::LSR::LSR(icu_74::LSR&&)"),
    ("_ZN6icu_743LSRC2EOS0_", "icu_74::LSR::LSR(icu_74::LSR&&)"),
    ("_ZSt3cin", "std::cin"),
    ("_ZSt4cerr", "std::cerr"),
    ("_ZSt4clog", "std::clog"),
    ("_ZSt4cout", "std::cout"),
    ("_ZTSa", "typeinfo name for signed char"),
    ("_ZNSaIcEC1Ev", "std::allocator<char>::allocator()"),
    ("_ZNSaIcEC2Ev", "std::allocator<char>::allocator()"),
    ("_ZTSs", "typeinfo name for short"),
    (
        "_ZNSsC1Ev",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::basic_string()",
    ),
    (
        "_ZNSdC1Ev",
        "std::basic_iostream<char, std::char_traits<char> >::basic_iostream()",
    ),
    (
        "_ZNSdC2Ev",
        "std::basic_iostream<char, std::char_traits<char> >::basic_iostream()",
    ),
    (
        "_ZNSdD0Ev",
        "std::basic_iostream<char, std::char_traits<char> >::~basic_iostream()",
    ),
    (
        "_ZNSdD1Ev",
        "std::basic_iostream<char, std::char_traits<char> >::~basic_iostream()",
    ),
    ("_ZTSb", "typeinfo name for bool"),
    (
        "_ZNSbIwSt11char_traitsIwESaIwEEC1Ev",
        "std::basic_string<wchar_t, std::char_traits<wchar_t>, std::allocator<wchar_t> >::basic_string()",
    ),
    (
        "_ZNKSi6sentrycvbEv",
        "std::basic_istream<char, std::char_traits<char> >::sentry::operator bool() const",
    ),
    (
        "_ZNKSo6sentrycvbEv",
        "std::basic_ostream<char, std::char_traits<char> >::sentry::operator bool() const",
    ),
    ("_ZTISt12codecvt_base", "typeinfo for std::codecvt_base"),
    (
        "_ZTSSt12codecvt_base",
        "typeinfo name for std::codecvt_base",
    ),
    (
        "_ZNK2ns5inner3OpscviEv",
        "ns::inner::Ops::operator int() const",
    ),
    (
        "_ZNK4llvm8TypeSizecvmEv",
        "llvm::TypeSize::operator unsigned long() const",
    ),
    (
        "_ZNSiC1Ev",
        "std::basic_istream<char, std::char_traits<char> >::basic_istream()",
    ),
    (
        "_ZNSoC1Ev",
        "std::basic_ostream<char, std::char_traits<char> >::basic_ostream()",
    ),
    (
        "_ZNSdC1EOSd",
        "std::basic_iostream<char, std::char_traits<char> >::basic_iostream(std::basic_iostream<char, std::char_traits<char> >&&)",
    ),
    (
        "_ZNSiC2Ev",
        "std::basic_istream<char, std::char_traits<char> >::basic_istream()",
    ),
    (
        "_ZNSoC2Ev",
        "std::basic_ostream<char, std::char_traits<char> >::basic_ostream()",
    ),
    (
        "_ZNSsC2Ev",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::basic_string()",
    ),
    (
        "_ZNSiD0Ev",
        "std::basic_istream<char, std::char_traits<char> >::~basic_istream()",
    ),
    (
        "_ZNSoD0Ev",
        "std::basic_ostream<char, std::char_traits<char> >::~basic_ostream()",
    ),
    (
        "_ZThn16_NSdD0Ev",
        "non-virtual thunk to std::basic_iostream<char, std::char_traits<char> >::~basic_iostream()",
    ),
    (
        "_ZNSiD1Ev",
        "std::basic_istream<char, std::char_traits<char> >::~basic_istream()",
    ),
    (
        "_ZNSoD1Ev",
        "std::basic_ostream<char, std::char_traits<char> >::~basic_ostream()",
    ),
    (
        "_ZNSsD1Ev",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::~basic_string()",
    ),
    (
        "_ZNSdD2Ev",
        "std::basic_iostream<char, std::char_traits<char> >::~basic_iostream()",
    ),
    (
        "_ZNSiD2Ev",
        "std::basic_istream<char, std::char_traits<char> >::~basic_istream()",
    ),
    (
        "_ZNSoD2Ev",
        "std::basic_ostream<char, std::char_traits<char> >::~basic_ostream()",
    ),
    (
        "_ZNSt15__uniq_ptr_dataINSt6thread6_StateESt14default_deleteIS1_ELb1ELb1EECI1St15__uniq_ptr_implIS1_S3_EEPS1_",
        "std::__uniq_ptr_data<std::thread::_State, std::default_delete<std::thread::_State>, true, true>::__uniq_ptr_impl(std::thread::_State*)",
    ),
    (
        "_ZNSt15__uniq_ptr_dataINSt6thread6_StateESt14default_deleteIS1_ELb1ELb1EECI2St15__uniq_ptr_implIS1_S3_EEPS1_",
        "std::__uniq_ptr_data<std::thread::_State, std::default_delete<std::thread::_State>, true, true>::__uniq_ptr_impl(std::thread::_State*)",
    ),
    (
        "_ZZ7use_allvENKUlvE_clEv",
        "use_all()::{lambda()#1}::operator()() const",
    ),
    (
        "_ZZ7use_allvENKUlOT_E_clIRiEEDaS0_",
        "auto use_all()::{lambda(auto:1&&)#1}::operator()<int&>(int&) const",
    ),
    (
        "_ZTIZN2ns5inner11with_lambdaEiEUliE_",
        "typeinfo for ns::inner::with_lambda(int)::{lambda(int)#1}",
    ),
    (
        "_ZTSZN2ns5inner11with_lambdaEiEUliE_",
        "typeinfo name for ns::inner::with_lambda(int)::{lambda(int)#1}",
    ),
    (
        "_ZNK2ns5inner13global_lambdaMUliE_clEi",
        "ns::inner::global_lambda::{lambda(int)#1}::operator()(int) const",
    ),
    (
        "_ZZN2ns5inner11with_lambdaEiENKUliE_clEi",
        "ns::inner::with_lambda(int)::{lambda(int)#1}::operator()(int) const",
    ),
    (
        "_ZZN2ns5inner11with_lambdaEiENUliE0_clEi",
        "ns::inner::with_lambda(int)::{lambda(int)#2}::operator()(int)",
    ),
    (
        "_ZN6icu_7411ICU_Utility13isUnprintableEi",
        "icu_74::ICU_Utility::isUnprintable(int)",
    ),
    (
        "_ZTIN4llvm3orc25EPCIndirectionUtilsAccessE",
        "typeinfo for llvm::orc::EPCIndirectionUtilsAccess",
    ),
    (
        "_ZTSN4llvm3orc25EPCIndirectionUtilsAccessE",
        "typeinfo name for llvm::orc::EPCIndirectionUtilsAccess",
    ),
    (
        "_ZN4llvm3orc19EPCIndirectionUtils7cleanupEv",
        "llvm::orc::EPCIndirectionUtils::cleanup()",
    ),
    (
        "_ZN4llvm9sandboxir8VecUtils16getFloorPowerOf2Ej",
        "llvm::sandboxir::VecUtils::getFloorPowerOf2(unsigned int)",
    ),
    ("_Z13UseCtxProfileB5cxx11", "UseCtxProfile[abi:cxx11]"),
    (
        "_ZNKSt6locale4nameB5cxx11Ev",
        "std::locale::name[abi:cxx11]() const",
    ),
    (
        "_ZN2ns5inner7tls_objB5cxx11E",
        "ns::inner::tls_obj[abi:cxx11]",
    ),
    (
        "_ZNK4llvm5Twine3strB5cxx11Ev",
        "llvm::Twine::str[abi:cxx11]() const",
    ),
    (
        "_Z18CodeGenDataUsePathB5cxx11",
        "CodeGenDataUsePath[abi:cxx11]",
    ),
    (
        "_ZN2ns5inner9tagged_fnB2v2Ei",
        "ns::inner::tagged_fn[abi:v2](int)",
    ),
    (
        "_ZN2ns5inner6TaggedB4tagA1mEv",
        "ns::inner::Tagged[abi:tagA]::m()",
    ),
    (
        "_ZN4llvm5RTLIB7getPOWIENS_3EVTE",
        "llvm::RTLIB::getPOWI(llvm::EVT)",
    ),
    (
        "_ZZ7use_allvENK3$_1clEv",
        "use_all()::$_1::operator()() const",
    ),
    (
        "_ZZN4llvm8hexdigitEjbE3LUT",
        "llvm::hexdigit(unsigned int, bool)::LUT",
    ),
    (
        "_ZZ7use_allvENK3$_0clIRiEEDaOT_",
        "auto use_all()::$_0::operator()<int&>(int&) const",
    ),
    (
        "_ZZN4llvm13hexDigitValueEcE3LUT",
        "llvm::hexDigitValue(char)::LUT",
    ),
    (
        "_ZZN2ns5inner10with_localEvE8guard_me",
        "ns::inner::with_local()::guard_me",
    ),
    (
        "_ZZN2ns5inner11with_lambdaEiEN3$_2clEi",
        "ns::inner::with_lambda(int)::$_2::operator()(int)",
    ),
    (
        "_ZNSolsEs",
        "std::basic_ostream<char, std::char_traits<char> >::operator<<(short)",
    ),
    (
        "_ZNSt13basic_ostreamIwSt11char_traitsIwEElsEs",
        "std::basic_ostream<wchar_t, std::char_traits<wchar_t> >::operator<<(short)",
    ),
    (
        "_ZZN2ns5inner11WithDefault1mEiiEd_NKUlvE_clEv",
        "ns::inner::WithDefault::m(int, int)::{default arg#1}::{lambda()#1}::operator()() const",
    ),
    (
        "_ZZN2ns5inner11WithDefault1mEiiEd0_NKUlvE_clEv",
        "ns::inner::WithDefault::m(int, int)::{default arg#2}::{lambda()#1}::operator()() const",
    ),
    ("_ZTIPFbRlE", "typeinfo for bool (*)(long&)"),
    ("_ZTSPFbRlE", "typeinfo name for bool (*)(long&)"),
    (
        "_ZNSirsEPFRSiS_E",
        "std::basic_istream<char, std::char_traits<char> >::operator>>(std::basic_istream<char, std::char_traits<char> >& (*)(std::basic_istream<char, std::char_traits<char> >&))",
    ),
    (
        "_ZNSolsEPFRSoS_E",
        "std::basic_ostream<char, std::char_traits<char> >::operator<<(std::basic_ostream<char, std::char_traits<char> >& (*)(std::basic_ostream<char, std::char_traits<char> >&))",
    ),
    (
        "_ZTIPFSt4pairIllEjjjE",
        "typeinfo for std::pair<long, long> (*)(unsigned int, unsigned int, unsigned int)",
    ),
    ("_ZTIN4llvm9DWARFUnitE", "typeinfo for llvm::DWARFUnit"),
    ("_ZTSN4llvm9DWARFUnitE", "typeinfo name for llvm::DWARFUnit"),
    (
        "_ZN4llvm3ARM8parseFPUENS_9StringRefE",
        "llvm::ARM::parseFPU(llvm::StringRef)",
    ),
    (
        "_ZN4llvm3ARM10getFPUNameENS0_7FPUKindE",
        "llvm::ARM::getFPUName(llvm::ARM::FPUKind)",
    ),
    (
        "_ZN4llvm3ARM13getFPUVersionENS0_7FPUKindE",
        "llvm::ARM::getFPUVersion(llvm::ARM::FPUKind)",
    ),
    (
        "_ZN4llvm11APFloatBase17Float8E4M3B11FNUZEv",
        "llvm::APFloatBase::Float8E4M3B11FNUZ()",
    ),
    (
        "_ZN4llvm3ARM13getFPUSynonymENS_9StringRefE",
        "llvm::ARM::getFPUSynonym(llvm::StringRef)",
    ),
    (
        "_ZN4llvm3ARM14getArchExtNameEm",
        "llvm::ARM::getArchExtName(unsigned long)",
    ),
    (
        "_ZN4llvm3ARM9parseArchENS_9StringRefE",
        "llvm::ARM::parseArch(llvm::StringRef)",
    ),
    (
        "_ZNKSsixEm",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::operator[](unsigned long) const",
    ),
    (
        "_ZNKSs2atEm",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::at(unsigned long) const",
    ),
    (
        "_ZNKSs3endEv",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::end() const",
    ),
    (
        "_ZNKSs4backEv",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::back() const",
    ),
    ("_ZNV2ns5inner4Base1gEv", "ns::inner::Base::g() volatile"),
    (
        "_ZNVK2ns5inner3Ops3cvqEv",
        "ns::inner::Ops::cvq() const volatile",
    ),
    ("_ZNR2ns5inner3Ops4refqEv", "ns::inner::Ops::refq() &"),
    (
        "_ZNKR2ns5inner3Ops5crefqEv",
        "ns::inner::Ops::crefq() const &",
    ),
    (
        "_ZNKRSt8optionalIN2ns5inner5ColorEE8value_orIS2_EES2_OT_",
        "ns::inner::Color std::optional<ns::inner::Color>::value_or<ns::inner::Color>(ns::inner::Color&&) const &",
    ),
    ("_ZNO2ns5inner3Ops4refqEv", "ns::inner::Ops::refq() &&"),
    (
        "_ZNO5clang6syntax14TokenCollector7consumeEv",
        "clang::syntax::TokenCollector::consume() &&",
    ),
    (
        "_ZNO5clang6format22MacroCallReconstructor10takeResultEv",
        "clang::format::MacroCallReconstructor::takeResult() &&",
    ),
    (
        "_ZTVSd",
        "vtable for std::basic_iostream<char, std::char_traits<char> >",
    ),
    (
        "_ZTVSi",
        "vtable for std::basic_istream<char, std::char_traits<char> >",
    ),
    (
        "_ZTVSo",
        "vtable for std::basic_ostream<char, std::char_traits<char> >",
    ),
    ("_ZTV8ACFUFile", "vtable for ACFUFile"),
    ("_ZTVSt5ctypeIcE", "vtable for std::ctype<char>"),
    ("_ZTIa", "typeinfo for signed char"),
    ("_ZTIb", "typeinfo for bool"),
    ("_ZTIc", "typeinfo for char"),
    ("_ZTId", "typeinfo for double"),
    ("_ZTIe", "typeinfo for long double"),
    ("_ZTSc", "typeinfo name for char"),
    ("_ZTSd", "typeinfo name for double"),
    ("_ZTSe", "typeinfo name for long double"),
    ("_ZTSf", "typeinfo name for float"),
    ("_ZTSg", "typeinfo name for __float128"),
    (
        "_ZTTSd",
        "VTT for std::basic_iostream<char, std::char_traits<char> >",
    ),
    (
        "_ZTTSi",
        "VTT for std::basic_istream<char, std::char_traits<char> >",
    ),
    (
        "_ZTTSo",
        "VTT for std::basic_ostream<char, std::char_traits<char> >",
    ),
    ("_ZTTSt9strstream", "VTT for std::strstream"),
    (
        "_ZThn16_NSdD1Ev",
        "non-virtual thunk to std::basic_iostream<char, std::char_traits<char> >::~basic_iostream()",
    ),
    (
        "_ZThn16_NSt9strstreamD0Ev",
        "non-virtual thunk to std::strstream::~strstream()",
    ),
    (
        "_ZThn16_NSt9strstreamD1Ev",
        "non-virtual thunk to std::strstream::~strstream()",
    ),
    (
        "_ZThn8_N5clang9ASTReaderD0Ev",
        "non-virtual thunk to clang::ASTReader::~ASTReader()",
    ),
    (
        "_ZTv0_n24_NSdD0Ev",
        "virtual thunk to std::basic_iostream<char, std::char_traits<char> >::~basic_iostream()",
    ),
    (
        "_ZTv0_n24_NSdD1Ev",
        "virtual thunk to std::basic_iostream<char, std::char_traits<char> >::~basic_iostream()",
    ),
    (
        "_ZTv0_n24_NSiD0Ev",
        "virtual thunk to std::basic_istream<char, std::char_traits<char> >::~basic_istream()",
    ),
    (
        "_ZTv0_n24_NSiD1Ev",
        "virtual thunk to std::basic_istream<char, std::char_traits<char> >::~basic_istream()",
    ),
    (
        "_ZTch0_v0_n24_N2ns5inner3VD14selfEv",
        "covariant return thunk to ns::inner::VD1::self()",
    ),
    (
        "_ZTch0_v0_n24_N2ns5inner3VD24selfEv",
        "covariant return thunk to ns::inner::VD2::self()",
    ),
    (
        "_ZTcv0_n32_v0_n24_N2ns5inner3VD14selfEv",
        "covariant return thunk to ns::inner::VD1::self()",
    ),
    (
        "_ZTcv0_n32_v0_n24_N2ns5inner3VD24selfEv",
        "covariant return thunk to ns::inner::VD2::self()",
    ),
    (
        "_ZGVNSt7collateIcE2idE",
        "guard variable for std::collate<char>::id",
    ),
    (
        "_ZGVNSt7collateIwE2idE",
        "guard variable for std::collate<wchar_t>::id",
    ),
    (
        "_ZGVNSt8messagesIcE2idE",
        "guard variable for std::messages<char>::id",
    ),
    (
        "_ZGVNSt8messagesIwE2idE",
        "guard variable for std::messages<wchar_t>::id",
    ),
    (
        "_ZTCN2ns5inner3VD2E0_NS0_3VD1E",
        "construction vtable for ns::inner::VD1-in-ns::inner::VD2",
    ),
    (
        "_ZTCNSt3__19strstreamE0_NS_13basic_istreamIcNS_11char_traitsIcEEEE",
        "construction vtable for std::__1::basic_istream<char, std::__1::char_traits<char> >-in-std::__1::strstream",
    ),
    (
        "_ZTCNSt3__19strstreamE0_NS_14basic_iostreamIcNS_11char_traitsIcEEEE",
        "construction vtable for std::__1::basic_iostream<char, std::__1::char_traits<char> >-in-std::__1::strstream",
    ),
    (
        "_ZTWN2ns5inner7tls_varE",
        "TLS wrapper function for ns::inner::tls_var",
    ),
    (
        "_ZTWN2ns5inner7tls_objB5cxx11E",
        "TLS wrapper function for ns::inner::tls_obj[abi:cxx11]",
    ),
    (
        "_ZTHN2ns5inner7tls_objB5cxx11E",
        "TLS init function for ns::inner::tls_obj[abi:cxx11]",
    ),
    (
        "_ZTHN4llvm8parallel11threadIndexE",
        "TLS init function for llvm::parallel::threadIndex",
    ),
    (
        "_ZTIN4llvm13FormatAdapterIRA16_KcEE",
        "typeinfo for llvm::FormatAdapter<char const (&) [16]>",
    ),
    (
        "_ZTSN4llvm13FormatAdapterIRA16_KcEE",
        "typeinfo name for llvm::FormatAdapter<char const (&) [16]>",
    ),
    (
        "_ZN2ns5inner8take_arrERA4_iPA2_A3_iRA6_Kc",
        "ns::inner::take_arr(int (&) [4], int (*) [2][3], char const (&) [6])",
    ),
    (
        "_ZN2ns5inner8take_vecEDv4_i",
        "ns::inner::take_vec(int __vector(4))",
    ),
    (
        "_ZTIN4llvm3pdb13NativeTypeUDTE",
        "typeinfo for llvm::pdb::NativeTypeUDT",
    ),
    (
        "_ZTIN4llvm3pdb13UDTLayoutBaseE",
        "typeinfo for llvm::pdb::UDTLayoutBase",
    ),
    (
        "_ZTSN4llvm3pdb13NativeTypeUDTE",
        "typeinfo name for llvm::pdb::NativeTypeUDT",
    ),
    (
        "_ZTSN4llvm3pdb13UDTLayoutBaseE",
        "typeinfo name for llvm::pdb::UDTLayoutBase",
    ),
    (
        "_ZN6icu_746Locale14setFromPOSIXIDEPKc",
        "icu_74::Locale::setFromPOSIXID(char const*)",
    ),
    (
        "_ZN4llvm22AIXSystemAssemblerPathB5cxx11E",
        "llvm::AIXSystemAssemblerPath[abi:cxx11]",
    ),
    (
        "_ZN6icu_7413ICUServiceKey16PREFIX_DELIMITERE",
        "icu_74::ICUServiceKey::PREFIX_DELIMITER",
    ),
    (
        "_ZN4llvm7codegen30getEnableAIXExtendedAltivecABIEv",
        "llvm::codegen::getEnableAIXExtendedAltivecABI()",
    ),
    (
        "_ZN4llvm16LTOCodeGenerator21useAIXSystemAssemblerEv",
        "llvm::LTOCodeGenerator::useAIXSystemAssembler()",
    ),
    ("_ZTIN4llvm9DomViewerE", "typeinfo for llvm::DomViewer"),
    ("_ZTSN4llvm9DomViewerE", "typeinfo name for llvm::DomViewer"),
    ("_ZNK4llvm8ILPValue4dumpEv", "llvm::ILPValue::dump() const"),
    ("_ZSt14in_place_indexILm0EE", "std::in_place_index<0ul>"),
    (
        "_ZN6icu_7414XLikelySubtagsD1Ev",
        "icu_74::XLikelySubtags::~XLikelySubtags()",
    ),
    (
        "_ZN6icu_7414XLikelySubtagsD2Ev",
        "icu_74::XLikelySubtags::~XLikelySubtags()",
    ),
    ("_ZTIDn", "typeinfo for decltype(nullptr)"),
    ("_ZTIPDn", "typeinfo for decltype(nullptr)*"),
    ("_ZN6icu_748LSTMDataD1Ev", "icu_74::LSTMData::~LSTMData()"),
    ("_ZN6icu_748LSTMDataD2Ev", "icu_74::LSTMData::~LSTMData()"),
    ("_ZTIDi", "typeinfo for char32_t"),
    ("_ZTIDs", "typeinfo for char16_t"),
    ("_ZTIDu", "typeinfo for char8_t"),
    (
        "_ZNSdC2EOSd",
        "std::basic_iostream<char, std::char_traits<char> >::basic_iostream(std::basic_iostream<char, std::char_traits<char> >&&)",
    ),
    (
        "_ZNSdaSEOSd",
        "std::basic_iostream<char, std::char_traits<char> >::operator=(std::basic_iostream<char, std::char_traits<char> >&&)",
    ),
    (
        "_ZNKSs4sizeEv",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::size() const",
    ),
    (
        "_ZNSs6resizeEm",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::resize(unsigned long)",
    ),
    (
        "_ZNSi6ignoreEli",
        "std::basic_istream<char, std::char_traits<char> >::ignore(long, int)",
    ),
    (
        "_ZNSi7getlineEPcl",
        "std::basic_istream<char, std::char_traits<char> >::getline(char*, long)",
    ),
    (
        "_ZNKSs8_M_limitEmm",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::_M_limit(unsigned long, unsigned long) const",
    ),
    (
        "_ZTIN4llvm7ELFYAML4FillE",
        "typeinfo for llvm::ELFYAML::Fill",
    ),
    (
        "_ZTSN4llvm7ELFYAML4FillE",
        "typeinfo name for llvm::ELFYAML::Fill",
    ),
    (
        "_ZNSirsERb",
        "std::basic_istream<char, std::char_traits<char> >::operator>>(bool&)",
    ),
    ("_ZN2ns5inner2U12umEv", "ns::inner::U1::um()"),
    (
        "_ZN4llvm4gsym10FileWriter7writeU8Eh",
        "llvm::gsym::FileWriter::writeU8(unsigned char)",
    ),
    (
        "_ZNK4llvm6DIType14getAlignInBitsEv",
        "llvm::DIType::getAlignInBits() const",
    ),
    ("_ZN4llvm10RAPBQPPass3KeyE", "llvm::RAPBQPPass::Key"),
    (
        "_ZNK5clang8QualType4dumpEv",
        "clang::QualType::dump() const",
    ),
    ("_ZTIn", "typeinfo for __int128"),
    ("_Znwm", "operator new(unsigned long)"),
    ("_Znam", "operator new[](unsigned long)"),
    ("_ZdlPv", "operator delete(void*)"),
    ("_ZdaPv", "operator delete[](void*)"),
    ("_ZN2ns5inner3OpslSEi", "ns::inner::Ops::operator<<=(int)"),
    (
        "_ZNKSs6lengthEv",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::length() const",
    ),
    (
        "_ZNSi4readEPcl",
        "std::basic_istream<char, std::char_traits<char> >::read(char*, long)",
    ),
    ("_ZN4llvm7DDGNodeD0Ev", "llvm::DDGNode::~DDGNode()"),
    (
        "_ZNKSi6gcountEv",
        "std::basic_istream<char, std::char_traits<char> >::gcount() const",
    ),
    (
        "_ZNSt6locale5_ImplC1Em",
        "std::locale::_Impl::_Impl(unsigned long)",
    ),
    (
        "_ZNSs4_Rep11_S_terminalE",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::_Rep::_S_terminal",
    ),
    (
        "_ZNK4llvm5APIntmlERKS0_",
        "llvm::APInt::operator*(llvm::APInt const&) const",
    ),
    (
        "_ZNK2ns5inner3OpsdvERKS1_",
        "ns::inner::Ops::operator/(ns::inner::Ops const&) const",
    ),
    ("_ZN12ACFUFirmwareC2Ev", "ACFUFirmware::ACFUFirmware()"),
    ("_ZN4llvm5VPlanD1Ev", "llvm::VPlan::~VPlan()"),
    ("_ZN9ACFUErrorD1Ev", "ACFUError::~ACFUError()"),
    (
        "_ZNK2ns5inner3OpseoERKS1_",
        "ns::inner::Ops::operator^(ns::inner::Ops const&) const",
    ),
    (
        "_ZNSt6localeaSERKS_",
        "std::locale::operator=(std::locale const&)",
    ),
    (
        "_ZN4llvm5APIntpLEm",
        "llvm::APInt::operator+=(unsigned long)",
    ),
    (
        "_ZN4llvm5APIntmIEm",
        "llvm::APInt::operator-=(unsigned long)",
    ),
    (
        "_ZN4llvm5APIntmLEm",
        "llvm::APInt::operator*=(unsigned long)",
    ),
    (
        "_ZN2ns5inner3OpsdVERKS1_",
        "ns::inner::Ops::operator/=(ns::inner::Ops const&)",
    ),
    (
        "_ZN2ns5inner3OpsrMERKS1_",
        "ns::inner::Ops::operator%=(ns::inner::Ops const&)",
    ),
    (
        "_ZN2ns5inner3OpsaNERKS1_",
        "ns::inner::Ops::operator&=(ns::inner::Ops const&)",
    ),
    (
        "_ZN2ns5inner3OpsoRERKS1_",
        "ns::inner::Ops::operator|=(ns::inner::Ops const&)",
    ),
    (
        "_ZN2ns5inner3OpseOERKS1_",
        "ns::inner::Ops::operator^=(ns::inner::Ops const&)",
    ),
    ("_ZN4llvm5nullsEv", "llvm::nulls()"),
    ("_ZN4llvm5ferrsEv", "llvm::ferrs()"),
    (
        "_ZN4llvm5APIntlSERKS0_",
        "llvm::APInt::operator<<=(llvm::APInt const&)",
    ),
    ("_ZN2ns5inner3OpsrSEi", "ns::inner::Ops::operator>>=(int)"),
    (
        "_ZNKSt6localeeqERKS_",
        "std::locale::operator==(std::locale const&) const",
    ),
    (
        "_ZNSi7getlineEPclc",
        "std::basic_istream<char, std::char_traits<char> >::getline(char*, long, char)",
    ),
    ("_ZN4llvm3lto3LTOD1Ev", "llvm::lto::LTO::~LTO()"),
    (
        "_ZNK2ns5inner3OpsgtERKS1_",
        "ns::inner::Ops::operator>(ns::inner::Ops const&) const",
    ),
    ("_ZN8ACFUFileC2Ev", "ACFUFile::ACFUFile()"),
    (
        "_ZNSi5ungetEv",
        "std::basic_istream<char, std::char_traits<char> >::unget()",
    ),
    (
        "_ZNSs6assignEmc",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::assign(unsigned long, char)",
    ),
    (
        "_ZNSs5frontEv",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::front()",
    ),
    (
        "_ZNK2ns5inner3OpsaaERKS1_",
        "ns::inner::Ops::operator&&(ns::inner::Ops const&) const",
    ),
    ("_ZN4llvm8RTTIRoot2IDE", "llvm::RTTIRoot::ID"),
    ("_ZN4llvm5APIntppEv", "llvm::APInt::operator++()"),
    ("_ZN4llvm5APIntmmEv", "llvm::APInt::operator--()"),
    (
        "_ZNKSs4copyEPcmm",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::copy(char*, unsigned long, unsigned long) const",
    ),
    (
        "_ZNK2ns5inner3OpspmEMS1_i",
        "ns::inner::Ops::operator->*(int ns::inner::Ops::*) const",
    ),
    (
        "_ZNKSs5emptyEv",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::empty() const",
    ),
    ("_ZNSt3__14clogE", "std::__1::clog"),
    ("_ZN4llvm8CFIFixup2IDE", "llvm::CFIFixup::ID"),
    ("_ZN4llvm4dbgsEv.cold", "llvm::dbgs() [clone .cold]"),
    (
        "_ZN4llvm4dbgsEv.constprop.0",
        "llvm::dbgs() [clone .constprop.0]",
    ),
    ("_ZN4llvm4dbgsEv@plt", "llvm::dbgs()@plt"),
    (
        "_ZN4llvm4dbgsEv.localalias",
        "llvm::dbgs() [clone .localalias]",
    ),
    ("_ZN4llvm4errsEv.part.0", "llvm::errs() [clone .part.0]"),
    (
        "_ZN4llvm4errsEv.constprop.0.isra.0",
        "llvm::errs() [clone .constprop.0] [clone .isra.0]",
    ),
    ("_ZN4llvm4errsEv@@GLIBCXX_3.4", "llvm::errs()@@GLIBCXX_3.4"),
    (
        "_ZN4llvm4errsEv.lto_priv.0",
        "llvm::errs() [clone .lto_priv.0]",
    ),
    ("_ZN4llvm4outsEv.isra.0", "llvm::outs() [clone .isra.0]"),
    ("_ZN4llvm4outsEv.cold.1", "llvm::outs() [clone .cold.1]"),
    (
        "_ZN4llvm4outsEv@GLIBCXX_3.4.21",
        "llvm::outs()@GLIBCXX_3.4.21",
    ),
    (
        "_ZN4llvm4outsEv.part.0.cold",
        "llvm::outs() [clone .part.0] [clone .cold]",
    ),
    (
        "_ZN4llvm3MD5C1Ev.constprop.0",
        "llvm::MD5::MD5() [clone .constprop.0]",
    ),
    ("_ZN4llvm3MD5C1Ev@plt", "llvm::MD5::MD5()@plt"),
    (
        "_ZN4llvm3MD5C1Ev.localalias",
        "llvm::MD5::MD5() [clone .localalias]",
    ),
    (
        "_ZN4llvm3MD5C2Ev.constprop.0.isra.0",
        "llvm::MD5::MD5() [clone .constprop.0] [clone .isra.0]",
    ),
    (
        "_ZN4llvm3MD5C2Ev@@GLIBCXX_3.4",
        "llvm::MD5::MD5()@@GLIBCXX_3.4",
    ),
    (
        "_ZN4llvm3MD5C2Ev.lto_priv.0",
        "llvm::MD5::MD5() [clone .lto_priv.0]",
    ),
    ("_ZN4llvm5fdbgsEv.cold.1", "llvm::fdbgs() [clone .cold.1]"),
    (
        "_ZN4llvm5fdbgsEv@GLIBCXX_3.4.21",
        "llvm::fdbgs()@GLIBCXX_3.4.21",
    ),
    (
        "_ZN4llvm5fdbgsEv.part.0.cold",
        "llvm::fdbgs() [clone .part.0] [clone .cold]",
    ),
    ("_ZN3FooC3Ev", "Foo::Foo()"),
    ("_ZN3fooIiE3barEv.cold", "foo<int>::bar() [clone .cold]"),
    ("_ZN3fooIiE3barEv.isra.0", "foo<int>::bar() [clone .isra.0]"),
    (
        "_ZNK3fooeqERKS_.part.0",
        "foo::operator==(foo const&) const [clone .part.0]",
    ),
    (
        "_ZNSt6vectorIiSaIiEE9push_backEOi@@GLIBCXX_3.4",
        "std::vector<int, std::allocator<int> >::push_back(int&&)@@GLIBCXX_3.4",
    ),
    (
        "_ZNSt6vectorIiSaIiEE9push_backERKi@plt",
        "std::vector<int, std::allocator<int> >::push_back(int const&)@plt",
    ),
    (
        "_ZTVN10__cxxabiv120__si_class_type_infoE@CXXABI_1.3",
        "vtable for __cxxabiv1::__si_class_type_info@CXXABI_1.3",
    ),
    ("_ZTW1x", "TLS wrapper function for x"),
    ("_ZTH1x", "TLS init function for x"),
    ("_ZGVZ1fvE1x", "guard variable for f()::x"),
    ("_ZZ1fvE1x_0", "f()::x"),
    (
        "_ZZ4mainENKUlvE_clEv",
        "main::{lambda()#1}::operator()() const",
    ),
    (
        "_ZZ4mainENKUliE0_clEi",
        "main::{lambda(int)#2}::operator()(int) const",
    ),
    ("_ZN12_GLOBAL__N_13fooEv", "(anonymous namespace)::foo()"),
    ("_ZL3barv", "bar()"),
    ("_Z1fIJidEEvDpT_", "void f<int, double>(int, double)"),
    ("_ZN1AcvT_IiEEv", "A::operator int<int>()"),
    ("_ZN1AdlEPv", "A::operator delete(void*)"),
    ("_ZN1AnwEm", "A::operator new(unsigned long)"),
    ("_ZN1AnaEm", "A::operator new[](unsigned long)"),
    ("_ZN1AdaEPv", "A::operator delete[](void*)"),
    ("_ZN1AptEv", "A::operator->()"),
    ("_ZN1AclEv", "A::operator()()"),
    ("_ZN1AixEi", "A::operator[](int)"),
    ("_ZN1AssERKS_", "A::operator<=>(A const&)"),
    ("_ZN1AcmES_", "A::operator,(A)"),
    ("_ZN1ApmEMS_i", "A::operator->*(int A::*)"),
    ("_ZN1AaaES_", "A::operator&&(A)"),
    ("_ZN1AooES_", "A::operator||(A)"),
    ("_ZN1AntEv", "A::operator!()"),
    ("_ZN1AcoEv", "A::operator~()"),
    ("_ZN1AppEv", "A::operator++()"),
    ("_ZN1AmmEi", "A::operator--(int)"),
    (
        "_Zli2_xPKcm",
        r#"operator"" _x(char const*, unsigned long)"#,
    ),
    ("_ZNKR1A1fEv", "A::f() const &"),
    ("_ZNO1A1fEv", "A::f() &&"),
    ("_ZNVK1A1fEv", "A::f() const volatile"),
    ("_Z1fM1AFivE", "f(int (A::*)())"),
    ("_Z1fM1Ai", "f(int A::*)"),
    ("_Z1fPFiPFvvEE", "f(int (*)(void (*)()))"),
    ("_Z1fRA10_i", "f(int (&) [10])"),
    ("_Z1fDn", "f(decltype(nullptr))"),
    ("_Z1fIXadL_Z1gvEEEvv", "void f<&(g())>()"),
    ("_ZThn16_N1D1fEv", "non-virtual thunk to D::f()"),
    ("_ZTv0_n24_N1D1fEv", "virtual thunk to D::f()"),
    ("_ZTch0_h16_N1D1fEv", "covariant return thunk to D::f()"),
    ("_ZTCN1DE16_N1BE", "construction vtable for B-in-D"),
    ("_ZN3fooE3bar", "foo(bar)"),
    ("_Z1fIiE", "f<int>"),
    ("_ZN3fooE", "foo"),
];

/// Names `c++filt` 2.42 prints as they are.
const LEFT_RAW: &[&str] = &[
    "_ZGRN1a1bE_",
    "_ZGR1x_",
    "_ZGRN3foo3barE0_",
    "_Z",
    "_ZN",
    "_ZN3fo",
    "_Z0",
    "_Z3fooIiEvT0_",
    "_Z3fooIiEvT1_",
    "_ZTV",
    "_ZNSt",
    "_ZZ1fvE",
    "_ZN1AC9Ev",
    "_ZN1AD9Ev",
    "_Z1fS_",
    "_Z1fT_",
    "_ZTh",
    "_ZN1AcvEv",
];

#[test]
fn the_whole_text_of_each_name_is_what_c_filt_prints() {
    assert!(PAIRS.len() >= 150, "{} pairs", PAIRS.len());
    let mut wrong = Vec::new();
    for &(mangled, text) in PAIRS {
        let ours = demangle_signature(mangled);
        if ours.as_deref() != Some(text) {
            wrong.push(format!("{mangled}\n  c++filt: {text}\n  ours:    {ours:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} differ:\n{}",
        wrong.len(),
        PAIRS.len(),
        wrong.join("\n")
    );
}

#[test]
fn names_c_filt_leaves_raw_are_left_raw() {
    for &mangled in LEFT_RAW {
        assert_eq!(demangle_signature(mangled), None, "{mangled}");
        // The name-only decoder's answer, if it has one, is all there is.
        assert_eq!(demangle(mangled), demangle_name_only(mangled), "{mangled}");
    }
}

/// The text without its clone and version suffixes.
fn plain(text: &str) -> &str {
    let text = text.split_once('@').map_or(text, |(text, _)| text);
    text.split_once(" [clone ").map_or(text, |(text, _)| text)
}

#[test]
fn the_shown_name_is_the_qualified_name_of_that_text() {
    for &(mangled, text) in PAIRS {
        let (shown, scheme) = demangle(mangled).unwrap_or_else(|| panic!("{mangled}"));
        assert!(shown.len() <= MAX_DEMANGLED_BYTES, "{mangled}");
        match scheme {
            // A special name is shown whole, without a version suffix.
            "itanium" => assert_eq!(
                shown,
                text.split_once('@').map_or(text, |(text, _)| text),
                "{mangled}"
            ),
            "itanium_name_only" => {
                // The name is in the text, and no parameter list ends it
                // unless the name itself ends in one (`operator()`, a
                // local name's function).
                let name = plain(&shown);
                assert!(plain(text).contains(name), "{mangled}: {shown} / {text}");
                assert_eq!(
                    shown.split_once(" [clone "),
                    text.split_once('@')
                        .map_or(text, |(text, _)| text)
                        .split_once(" [clone ")
                        .map(|(_, clones)| (name, clones)),
                    "{mangled}"
                );
            }
            other => panic!("{mangled}: {other}"),
        }
        // Where the name-only decoder answers, the answers agree up to the
        // clone suffix it drops and the unnamed namespace it does not read.
        if let Some((legacy, scheme)) = demangle_name_only(mangled) {
            assert_eq!(scheme, "itanium_name_only", "{mangled}");
            assert_eq!(
                legacy.replace("_GLOBAL__N_1", "(anonymous namespace)"),
                plain(&shown),
                "{mangled}"
            );
        }
    }
    for (mangled, shown, scheme) in [
        (
            "_ZNSt6vectorIiSaIiEE9push_backERKi@plt",
            "std::vector<int, std::allocator<int> >::push_back",
            "itanium_name_only",
        ),
        (
            "_ZNK3fooeqERKS_.part.0",
            "foo::operator== [clone .part.0]",
            "itanium_name_only",
        ),
        (
            "_ZN1AcvT_IiEEv",
            "A::operator int<int>",
            "itanium_name_only",
        ),
        (
            "_ZZ4mainENKUliE0_clEi",
            "main::{lambda(int)#2}::operator()",
            "itanium_name_only",
        ),
        (
            "_ZN12_GLOBAL__N_13fooEv",
            "(anonymous namespace)::foo",
            "itanium_name_only",
        ),
        ("_Z1fIJidEEvDpT_", "f<int, double>", "itanium_name_only"),
        ("_ZZ1fvE1x_0", "f()::x", "itanium_name_only"),
        ("_ZN3FooC3Ev", "Foo::Foo", "itanium_name_only"),
        (
            "_ZTVN10__cxxabiv120__si_class_type_infoE@CXXABI_1.3",
            "vtable for __cxxabiv1::__si_class_type_info",
            "itanium",
        ),
        ("_ZThn16_N1D1fEv", "non-virtual thunk to D::f()", "itanium"),
        ("_ZGVZ1fvE1x", "guard variable for f()::x", "itanium"),
        (
            "_ZTCN1DE16_N1BE",
            "construction vtable for B-in-D",
            "itanium",
        ),
    ] {
        assert_eq!(
            demangle(mangled),
            Some((shown.to_owned(), scheme)),
            "{mangled}"
        );
    }
}

#[test]
fn rust_names_are_not_read_as_c_plus_plus() {
    // A legacy Rust path is checked first; a v0 name is not decoded.
    assert_eq!(
        demangle("_ZN4core3fmt5write17h0123456789abcdefE"),
        Some(("core::fmt::write".to_owned(), "rust_legacy"))
    );
    assert_eq!(
        demangle("_ZN4core3fmt5write17h0123456789abcdefE.llvm.123"),
        Some(("core::fmt::write".to_owned(), "rust_legacy"))
    );
    assert_eq!(demangle("_RNvCs1234_7mycrate3foo"), None);
    assert_eq!(demangle_signature("_RNvCs1234_7mycrate3foo"), None);
}

/// A small deterministic generator (xorshift64*).
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }
}

/// Decode `name` every way and check the bounds of what comes back.
fn decode_bounded(name: &str) {
    if let Some((text, _)) = demangle(name) {
        assert!(text.len() <= MAX_DEMANGLED_BYTES, "{name}");
    }
    if let Some(text) = demangle_signature(name) {
        assert!(text.len() <= MAX_OUTPUT_BYTES + name.len(), "{name}");
    }
}

/// Where a nested name may hold a substitution, a template parameter, a
/// decltype and a data-member mark: each shape with what `c++filt` 2.42
/// prints for it, `None` when it leaves the name raw. The decoder refuses
/// exactly the ones `c++filt` refuses.
#[test]
fn the_parts_of_a_nested_name_are_accepted_where_c_filt_accepts_them() {
    for (mangled, text) in [
        ("_ZNSaE", None),
        ("_ZNSaIcEE", Some("std::allocator<char>")),
        ("_ZNStE", None),
        ("_ZN3fooS_E", None),
        ("_ZN3fooS_3barE", None),
        ("_ZN3fooS_3barEv", None),
        ("_ZN3fooSt3barEv", None),
        ("_ZN3fooSa3barEv", None),
        ("_ZN3fooSsE", None),
        ("_ZNSt3fooSaE", None),
        ("_ZN1aT_1bE", None),
        ("_ZN1aIiET_1bEv", None),
        ("_Z1fIiEvN1aT_1bE", None),
        ("_Z1fIiEvN1aT_E", None),
        ("_Z1fIiEvNT_1bE", Some("void f<int>(int::b)")),
        ("_ZN3fooDtfp_E1bEv", None),
        ("_Z1fIiEvN1aDtfp_E1bE", None),
        (
            "_Z1fIiEvNDtfp_E1bE",
            Some("void f<int>(decltype ({parm#1})::b)"),
        ),
        ("_ZN1aM1bE", Some("a::b")),
        ("_ZN1a1bMEv", None),
        ("_ZN1a1bMUlvE_E", Some("a::b::{lambda()#1}")),
        (
            "_ZN1a1bMUlvE_clEv",
            Some("a::b::{lambda()#1}::operator()()"),
        ),
        ("_ZN1AMS_E", None),
        ("_ZN1a1bS_Ev", None),
        ("_ZN1aS0_1bEv", None),
        ("_ZNS_1aE", None),
        ("_ZN1aI1bES0_E", None),
        ("_ZNK1aS_Ev", None),
    ] {
        assert_eq!(demangle_signature(mangled).as_deref(), text, "{mangled}");
        assert_eq!(demangle(mangled).is_some(), text.is_some(), "{mangled}");
    }
}

/// Names that nest as deep as the bounds allow without the parser
/// recursing: each template argument holds the one before it, as a
/// substitution, in a template, a pointer, a function or an expression.
fn deepest() -> Vec<String> {
    let seq = |id: u32| {
        let digit = |value| char::from_digit(value, 36).unwrap().to_ascii_uppercase();
        if id < 36 {
            format!("S{}_", digit(id))
        } else {
            format!("S{}{}_", digit(id / 36), digit(id % 36))
        }
    };
    let mut names = Vec::new();
    for levels in [60_u32, 126, 127, 128, 200, 400] {
        // `f` is `S_`, `a` is `S0_`; `b<..>` adds `b` and itself.
        let mut templates = "_Z1fI1a".to_owned();
        // `a` is `S0_`; each `P` adds one.
        let mut pointers = "_Z1fI1a".to_owned();
        // `a` is `S0_`; each function type adds one.
        let mut functions = "_Z1fI1a".to_owned();
        for level in 0..levels {
            templates.push_str(&format!("1bI{}E", seq(2 * level)));
            pointers.push_str(&format!("P{}", seq(level)));
            functions.push_str(&format!("F{}vE", seq(level)));
        }
        for mut name in [templates, pointers, functions] {
            name.push_str("EvT_");
            names.push(name.clone());
            // As the name of a special symbol, and with every argument a
            // parameter too.
            names.push(name.replacen("_Z", "_ZGV", 1));
            names.push(format!("{}DpT_", name.strip_suffix("T_").unwrap()));
        }
    }
    // The parser's own recursion, at and past its bound.
    for depth in [63, 64, 65, 250, 1000] {
        names.push(format!("_Z1f{}i", "P".repeat(depth)));
        names.push(format!("_Z1f{}i{}", "PF".repeat(depth), "E".repeat(depth)));
        names.push(format!(
            "_Z1fI{}i{}EvT_",
            "1aI".repeat(depth),
            "E".repeat(depth)
        ));
        names.push(format!("_Z1fIX{}Li1E{}EEvv", "ng".repeat(depth), ""));
        names.push(format!("_Z{}1x{}", "N1a".repeat(depth), "E".repeat(depth)));
        names.push(format!("_Z{}1xE", "Z1fvE".repeat(depth)));
    }
    names
}

/// At least one of the deepest shapes decodes: they are not all refused
/// before the depth is reached.
#[test]
fn a_name_nested_to_the_bound_still_decodes() {
    let decoded = deepest()
        .iter()
        .filter(|name| demangle_signature(name).is_some())
        .count();
    assert!(decoded >= 3, "{decoded}");
}

#[test]
fn truncated_and_mutated_names_neither_panic_nor_run_long() {
    const ALPHABET: &[u8] = b"0123456789_ESTNKIJLXZPRODCUABFMGVQWYabcdefghijklmnopqrstuvwxyz.@$";
    const OPENERS: &[&str] = &[
        "X", "U", "Q", "L", "l", "p", "q", "u", "w", "x", "z", "fp", "fL", "fl", "fr", "sr", "cl",
        "cv", "il", "tl", "sZ", "sP", "sp", "Dp", "Dt", "DT", "Dv", "nw", "dt", "pt", "qu", "ix",
        "ds", "rq", "Tn", "Tt", "Ty", "Tp", "Tk",
    ];
    let started = std::time::Instant::now();
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut decoded = 0_usize;
    for &(mangled, _) in PAIRS {
        // Every prefix: a table can cut a name anywhere.
        for end in 0..mangled.len() {
            decode_bounded(&mangled[..end]);
            decoded += 1;
        }
        // Replaced, inserted, removed and repeated bytes.
        for _ in 0..24 {
            let mut bytes = mangled.as_bytes().to_vec();
            for _ in 0..1 + random.below(3) {
                let at = random.below(bytes.len());
                match random.below(5) {
                    0 => bytes[at] = ALPHABET[random.below(ALPHABET.len())],
                    1 => bytes.insert(at, ALPHABET[random.below(ALPHABET.len())]),
                    // What opens an expression, a constraint, a vendor
                    // qualifier or a pack: the alphabet alone rarely puts
                    // one where the grammar reads it.
                    4 => {
                        let token = OPENERS[random.below(OPENERS.len())];
                        bytes.splice(at..at, token.bytes());
                    }
                    2 if bytes.len() > 3 => {
                        bytes.remove(at);
                    }
                    _ => {
                        let end = (at + 1 + random.below(8)).min(bytes.len());
                        let piece = bytes[at..end].to_vec();
                        let times = 1 + random.below(40);
                        for _ in 0..times {
                            bytes.splice(at..at, piece.iter().copied());
                        }
                    }
                }
            }
            decode_bounded(&String::from_utf8(bytes).unwrap());
            decoded += 1;
        }
    }
    // Shapes made to exhaust a decoder: deep nesting, substitutions that
    // double, counts beyond the name, and bytes outside the grammar.
    let mut hostile = vec![
        format!("_Z1f{}i", "P".repeat(5000)),
        format!("_Z1f{}i", "P".repeat(60)),
        format!("_Z{}1aE", "N".repeat(4000)),
        format!("_ZN1a{}E", "I".repeat(3000)),
        format!("_Z1fI{}E", "IiE".repeat(1000)),
        format!("_Z1f{}", "S_".repeat(2000)),
        format!("_Z1fPFvv{}E", "S_".repeat(1500)),
        format!("_Z1f{}v", "PF".repeat(1000)),
        format!("_Z1fI{}EvT_", "J".repeat(2000)),
        format!("_Z1f{}", "DpT_".repeat(1000)),
        format!("_Z1fIXpl{}EEvv", "plLi1E".repeat(800)),
        format!("_Z1fDT{}E", "cl".repeat(2000)),
        format!("_ZZ{}E1x", "Z1fvE".repeat(800)),
        format!("_ZN{}E", "1a".repeat(2000)),
        format!("_Z{}", "9".repeat(4000)),
        "_Z99999999999999999999foo".to_owned(),
        "_Z4294967296foo".to_owned(),
        "_ZN3foo\u{e9}3barEv".to_owned(),
        "_Z3fo\0ov".to_owned(),
        format!("_Z3foov{}", ".cold".repeat(1000)),
        format!("_Z3foov{}", "@".repeat(1000)),
        format!("_ZTV{}", "N".repeat(3000)),
        format!("_ZGV{}", "Z".repeat(3000)),
        format!("_ZTh{}_1f", "n9".repeat(1500)),
    ];
    // Each type doubles the text of the one before it.
    let mut doubling = String::from("_Z1fI");
    doubling.push_str("St4pairIiiE");
    for index in 0..30 {
        let seq = if index == 0 {
            "S_".to_owned()
        } else {
            format!(
                "S{}_",
                char::from_digit(index - 1, 36)
                    .unwrap()
                    .to_ascii_uppercase()
            )
        };
        doubling.push_str(&format!("St4pairI{seq}{seq}E"));
    }
    doubling.push_str("EvT_");
    hostile.push(doubling);
    hostile.extend(deepest());
    decoded += hostile.len();
    // The deepest shapes on a small stack, in this (unoptimized) build:
    // the printer's 256 levels and the parser's 64 fit a 1 MiB thread.
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            for name in &hostile {
                decode_bounded(name);
            }
        })
        .unwrap()
        .join()
        .expect("the decoder overflowed a 1 MiB stack");
    assert!(decoded > 10_000, "{decoded}");
    // Microseconds each in an optimized build; the bound only has to catch
    // a decoder that does not stop.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(120),
        "{decoded} names took {:?}",
        started.elapsed()
    );
}
