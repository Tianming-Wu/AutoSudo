#include <SharedCppLib2/sha256.hpp>
#include "approval.hpp"
#include "auth_ui.hpp"

static_assert(authui::remainingMs(11000, 1000) == 10000);
static_assert(authui::remainingMs(11000, 10999) == 1);
static_assert(!authui::remainingMs(11000, 11000));
static_assert(!authui::remainingMs(11000, 11001));
static_assert(!authui::remainingMs(11001, 1000));
static_assert(!explicitApproval(true, 0));
static_assert(!explicitApproval(true, static_cast<unsigned long>(AuthUIResult::Deny)));
static_assert(!explicitApproval(false, static_cast<unsigned long>(AuthUIResult::Allow)));
static_assert(!explicitApproval(true, 0xC0000005));
static_assert(explicitApproval(true, static_cast<unsigned long>(AuthUIResult::Allow)));
#include "authlib.hpp"
#include "keyvault.hpp"
#include "sdk.hpp"
#include <SharedCppLib2/xkeydb.hpp>
#include <SharedCppLib2/string.hpp>
#include <SharedCppLib2/windigisign.hpp>
#include <windows.h>
#include <fstream>
#include <iostream>
#include <algorithm>

// Link the production persistence and rule code with an isolated test vault.
// Never read, write or delete the installed policy or registry key.
static fs::path dir;
static bool wrongKey = false;
fs::path authlib::dataDirectory() { return dir; }
scl2::secure_bytearray keyvault::acquire(bool)
{
    scl2::secure_bytearray key;
    key.resize(32);
    std::memset(key.data(), wrongKey ? 2 : 1, 32);
    return key;
}

static void check(bool value, const char* what)
{
    if (!value) throw std::runtime_error(what);
}

int wmain(int argc, wchar_t** argv)
try {
    using Type = ApprovalRule::Type;
    using Op = ApprovalRule::EType;
    using Action = ApprovalRule::Action;
    using namespace scl2;
    if (argc == 2) {
        std::vector<RuleEntry> entries;
        std::string error;
        ApprovalEngine isolated(false);
        check(AutoSudoSdk::ReadRules(argv[1], entries, &error), "export decode");
        check(isolated.importRules(entries, error), "export validation");
        auto restored = ApprovalEngine::load(ApprovalEngine::dump(isolated));
        check(restored.listRules().size() == entries.size(), "tree migration round trip");
        std::cout << entries.size() << " entries validated offline\n";
        return 0;
    }
    if (argc == 3) {
        auto pin = bytearray::fromHex(scl2::wstr_to_str(argv[2]));
        check(authlib::matchesPublisher(argv[1], pin), "expected verified signer");
        pin.data()[0] ^= std::byte{1};
        check(!authlib::matchesPublisher(argv[1], pin), "wrong publisher accepted");
        return 0;
    }
    dir = fs::temp_directory_path() / ("autosudo-test-" + std::to_string(GetCurrentProcessId()));
    check(fs::create_directory(dir), "test directory exists");
    const auto file = dir / "rules.db";
    auto pin = bytearray::fromHex(std::string(64, 'a'));
    auto path = bytearray::fromStdString("C:\\UniqueRuleMarker\\sample.exe");
    ApprovalEngine engine(false);
    check(engine.loadFile(), "fresh database");
    ApprovalRequest request{};
    request.perm = PermissionLevel::Admin;
    check(ApprovalEngine::evaluate(request).result == ApprovalResultId::RequestConfirmation,
          "empty policy approved admin");
    engine.create(Type::FullPathRule, Op::Equal, Action::Approve, PermissionLevel::Admin, path);
    engine.create(Type::DigitalSignatureRule, Op::Equal, Action::Deny, PermissionLevel::System, pin);
    auto rules = engine.listRules();
    check(rules.size() == 2, "create rules");
    check(AutoSudoSdk::ParseRulePayload(rules.back()) == pin.toHex(), "SDK publisher round trip");
    check(!authlib::matchesPublisher(argv[0], pin), "unsigned test binary accepted");
    std::string reason;
    auto broken = rules;
    broken.back().payload = {};
    check(!engine.importRules(broken, reason), "empty signature accepted");
    broken = rules;
    broken.back().etype = 1 /* retired NotEqual */;
    check(!engine.importRules(broken, reason), "negative publisher comparison accepted");
    check(engine.listRules().size() == 2 && engine.save(), "save rules");
    {
        xkeydb::database probe(file);
        check(probe.isEncrypted() && probe.needsSecret(), "unprotected database");
        std::ifstream stream(file, std::ios::binary);
        std::string bytes{std::istreambuf_iterator<char>(stream), {}};
        check(bytes.find("UniqueRuleMarker") == std::string::npos, "plaintext path");
    }
    wrongKey = true;
    auto edited = engine.draft();
    check(edited.importRules({}, reason) && !engine.commit(edited) && engine.listRules().size() == 2,
          "failed write changed active rules");
    check(!engine.loadFile() && fs::exists(file), "wrong key");
    wrongKey = false;
    check(engine.loadFile() && engine.listRules().size() == 2, "encrypted round trip");
    auto old = ApprovalEngine::dump(engine);
    old.data()[4] = std::byte{2};
    bool rejected = false;
    try { ApprovalEngine::load(old); } catch (const std::exception&) { rejected = true; }
    check(rejected, "legacy DB interpreted as tree");
    auto node = [](uint16_t id, uint16_t parent, Type type, std::string value) {
        RuleEntry r{};
        r.uid = r.order = id;
        r.name = "test";
        r.type = static_cast<uint16_t>(type);
        r.parentUid = parent;
        r.action = static_cast<uint32_t>(parent ? Action::Deny : Action::Approve);
        r.allowUpTo = parent ? PermissionLevel::User : PermissionLevel::Admin;
        r.payload = bytearray::fromStdString(value);
        return r;
    };
    using Decision = ApprovalResultId;
    std::vector<RuleEntry> tree{
        node(1, 0, Type::ExecutableNameRule, "sample.exe"),
        node(2, 1, Type::ParameterRule, "one"),
        node(3, 1, Type::CallerPathRule, "client"),
        node(4, 3, Type::SidRule, "S-1-5-18")
    };
    request.executable = L"sample.exe";
    request.callerPath = "client";
    request.user_sid = "S-1-5-18";
    auto expect = [&](Decision expected) {
        check(engine.importRules(tree, reason), "valid tree rejected");
        auto preview = ApprovalEngine::evaluate(request, true);
        check(preview.result == expected && !preview.trace.empty() &&
              preview.result == ApprovalEngine::evaluate(request).result, "tree decision");
    };
    expect(Decision::Approved);
    request.user_sid = "S-1-5-19";
    expect(Decision::RequestConfirmation);
    request.arguments.push_back(L"one");
    expect(Decision::Approved);
    tree[1].disabled = tree[2].disabled = true;
    expect(Decision::RequestConfirmation);
    tree[1].disabled = false;
    tree[1].negate = true;
    expect(Decision::RequestConfirmation);
    request.arguments.clear();
    expect(Decision::Approved);
    request.perm = PermissionLevel::System;
    expect(Decision::RequestConfirmation);
    check(ApprovalEngine::evaluate(request).insufficientLevel, "missing permission warning");
    tree[0].action = static_cast<uint32_t>(Action::Deny);
    expect(Decision::Denied);
    check(engine.save() && engine.loadFile() && engine.listRules()[1].negate &&
          engine.listRules()[2].disabled && engine.listRules()[3].parentUid == 3, "tree persistence");
    RuleEngineOperationRequest op{};
    op.op = RuleEngineOperation::Import;
    op.payload = RuleSet{tree}.dump();
    op.expectedDigest = pin;
    auto wire = RuleEngineOperationRequest::load(op.dump());
    check(wire.expectedDigest == pin && RuleSet::load(wire.payload).rules.at(3).parentUid == 3,
          "control protocol tree");
    tree[0].parentUid = 4;
    check(!engine.importRules(tree, reason), "cycle");
    tree[0].parentUid = 50;
    check(!engine.importRules(tree, reason), "orphan");
    check(engine.remove(3) && engine.listRules().size() == 2, "subtree deletion");
    {
        auto sample = dir / "sample.exe";
        std::ofstream(sample, std::ios::binary) << "abc";
        request.executable = sample;
        request.perm = PermissionLevel::Admin;
        tree = {node(1, 0, Type::FullPathRule, scl2::wstr_to_str(sample.wstring())),
                node(2, 1, Type::HashRule, std::string(32, 'a'))};
        expect(Decision::RequestConfirmation);
        check(ApprovalEngine::evaluate(request).hashMismatch, "missing hash warning");
        tree[1].disabled = true;
        expect(Decision::RequestConfirmation);
        check(!ApprovalEngine::evaluate(request).hashMismatch, "disabled hash warning");
        tree[1].disabled = false;
        tree.push_back(node(3, 1, Type::HashRule, ""));
        tree[2].payload = sha256::hash(bytearray::fromStdString("abc"));
        expect(Decision::Approved);
        check(!ApprovalEngine::evaluate(request).hashMismatch, "alternate allowed hash warning");
        tree = {node(1, 0, Type::HashRule, std::string(32, 'a'))};
        expect(Decision::RequestConfirmation);
        check(!ApprovalEngine::evaluate(request).hashMismatch, "unrelated hash warning");
        auto profile = dir / "profile.ps1";
        std::ofstream(profile, std::ios::binary) << "abc";
        tree = {node(1, 0, Type::FullPathRule, scl2::wstr_to_str(sample.wstring())),
                node(2, 1, Type::CompanionHashRule, "")};
        tree[1].payload = sha256::hash(bytearray::fromStdString("abc"));
        tree[1].payload.append(bytearray::fromStdString(scl2::wstr_to_str(profile.wstring())));
        expect(Decision::Approved);
        std::ofstream(profile, std::ios::binary) << "changed";
        expect(Decision::RequestConfirmation);
        check(ApprovalEngine::evaluate(request).hashMismatch, "missing companion warning");
        fs::remove(profile);
        tree[1].negate = true;
        expect(Decision::Fail);
        tree[1].parentUid = 0;
        check(!engine.importRules(tree, reason), "standalone companion");
        tree[1].parentUid = 1;
        tree[1].payload = tree[1].payload.subarr(0,32);
        tree[1].payload.append(bytearray::fromStdString("..\\profile.ps1"));
        check(!engine.importRules(tree, reason), "relative companion path");
        fs::remove(sample);
    }
    tree = {node(1, 0, Type::HashRule, std::string(32, 'a'))};
    tree[0].negate = true;
    request.executable = dir / "missing.exe";
    expect(Decision::Fail);
    tree = {node(1, 0, Type::ParameterRule, "[")};
    tree[0].etype = static_cast<uint8_t>(Op::RegexMatch);
    check(!engine.importRules(tree, reason), "invalid regex");
    tree = {node(1, 0, Type::TimeRule, "23:59:59")};
    tree[0].etype = static_cast<uint8_t>(Op::LessEqual);
    tree[0].allowUpTo = PermissionLevel::System;
    expect(Decision::Approved);
    tree[0].type = static_cast<uint16_t>(Type::DateRule);
    tree[0].payload = bytearray::fromStdString("2025-02-29");
    check(!engine.importRules(tree, reason), "invalid calendar date");
    tree = {node(1, 0, Type::ArgumentCountRule, "")};
    tree[0].payload.append<uint32_t>(0);
    request.perm = PermissionLevel::Admin;
    expect(Decision::Approved);
    tree.push_back(node(2, 1, Type::PermissionRule, ""));
    tree[1].payload.append<uint32_t>(2);
    expect(Decision::RequestConfirmation);
    tree[1].negate = true;
    expect(Decision::Approved);
    auto corrupt = RuleSet{tree}.dump();
    corrupt.append<uint8_t>(1);
    rejected = false;
    try { RuleSet::load(corrupt); } catch (const std::exception&) { rejected = true; }
    check(rejected, "trailing tree data");
    check(engine.commit(edited) && engine.loadFile() && engine.listRules().empty(),
          "encrypted empty policy");
    check(engine.importRules(tree, reason) && engine.save(), "save recovery test tree");
    const auto backup = dir / "rules.recovery.db";
    check(fs::exists(backup), "snapshot missing");
    {
        std::fstream stream(file, std::ios::binary | std::ios::in | std::ios::out);
        stream.seekg(-1, std::ios::end);
        char byte = static_cast<char>(stream.get() ^ 1);
        stream.seekp(-1, std::ios::end);
        stream.put(byte);
    }
    check(engine.loadFile() && engine.recovering() && engine.listRules().size() == 2,
          "verified recovery snapshot unavailable");
    check(ApprovalEngine::evaluate(request).result == Decision::RequestConfirmation &&
          !engine.save() && !engine.commit(edited), "recovery is not read-only");
    RuleListResponse list;
    list.recovery = true;
    list.rules = engine.listRules();
    auto reviewed = RuleListResponse::load(list.dump());
    check(reviewed.recovery && !engine.restore(pin), "stale recovery");
    auto digest = sha256::hash(RuleSet{reviewed.rules}.dump());
    check(engine.restore(digest) && !engine.recovering() && engine.loadFile() &&
          ApprovalEngine::evaluate(request).result == Decision::Approved, "explicit restore");
    bool archived = false;
    for (const auto& item : fs::directory_iterator(dir)) {
        if (item.path().filename().string().starts_with("rules.damaged-")) {
            archived = true;
            fs::remove(item.path());
        }
    }
    check(archived, "damaged database not retained");
    fs::remove(file);
    check(engine.loadFile() && engine.recovering() && !fs::exists(file), "missing primary recreated");
    fs::remove(backup);
    check(!engine.restore(digest), "missing snapshot restored");
    {
        xkeydb::database legacy(file);
        legacy.initialize();
        legacy.lock(keyvault::acquire(false), xkeydb::cipher_algo::none, 1000);
    }
    check(!engine.loadFile() && !engine.save(), "accepted unencrypted active database");
    fs::remove(file);
    // Valid XKeyDB authentication, but an invalid condition under a different root.
    tree.push_back(node(3, 0, Type::Constant, ""));
    tree.push_back(node(4, 3, Type::HashRule, "bad"));
    auto image = ApprovalEngine::dump(engine).subarr(0, 6);
    image.append(RuleSet{tree}.dump());
    {
        xkeydb::database malformed(file);
        malformed.initialize();
        malformed.lock(keyvault::acquire(false), xkeydb::cipher_algo::aes_cbc_256, 1000);
        check(malformed.setValue("engine", variant(image)) == xkeydb::xkeydb_error::None, "fixture");
        malformed.save();
    }
    check(engine.loadFile() && engine.partialRecovery() && engine.recovering(), "partial recovery");
    auto kept = engine.listRules();
    check(kept.size() == 2 && kept[0].uid == 1 && kept[0].disabled && kept[1].parentUid == 1,
          "bad branch retained or approval still enabled");
    check(engine.restore(sha256::hash(RuleSet{kept}.dump())) && engine.loadFile() &&
          !engine.recovering() && ApprovalEngine::evaluate(request).result == Decision::RequestConfirmation,
          "partial recovery persisted unsafe approval");
    for (const auto& item : fs::directory_iterator(dir))
        if (item.path().filename().string().starts_with("rules.damaged-")) fs::remove(item.path());
    fs::remove(file);
    fs::remove(backup);
    fs::remove(dir);
    return 0;
} catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
}
