#include "approval.hpp"

#include <algorithm>
#include <windows.h>
#include <functional>
#include <iomanip>
#include <sstream>
#include <SharedCppLib2/windigisign.hpp>
#include <fstream>
#include <chrono>
#include <cstring>
#include <set>
#include <stdexcept>
#include <string_view>

// Thanks to the single-instance design of logt, this is as easy as including the header here.
#include <SharedCppLib2/logt.hpp>
#include <SharedCppLib2/basics.hpp>
#include <SharedCppLib2/sha256.hpp>
#include <SharedCppLib2/string.hpp>
#include <SharedCppLib2/xkeydb.hpp>
#include <SharedCppLib2/fileio.hpp>

#include "authlib.hpp"
#include "keyvault.hpp"

SINGLE_INSTANCE_IMPL(ApprovalEngine);

namespace {

using Type = ApprovalRule::Type;
using Op = ApprovalRule::EType;
using Match = ApprovalRule::Match;

const char* timeFormat(Type type)
{
    if (type == Type::DateRule) return "%Y-%m-%d";
    if (type == Type::TimeRule) return "%H:%M:%S";
    return "%Y-%m-%d %H:%M:%S";
}

template<class T> bool compare(const T& actual, const T& value, Op op)
{
    switch (op) {
    case Op::Equal: return actual == value;
    case Op::Greater: return actual > value;
    case Op::GreaterEqual: return actual >= value;
    case Op::Less: return actual < value;
    case Op::LessEqual: return actual <= value;
    default: throw std::logic_error("Invalid comparison");
    }
}

bool numeric(Op op)
{
    return op == Op::Equal || (op >= Op::Greater && op <= Op::LessEqual);
}

// The first bytes of a rule database, followed by the format version and the rule count.
// Without it, a file written by an older service would be read as if the current layout
// applied, and every field after the first would mean something else.
constexpr char databaseMagic[] = "ASRD";
constexpr uint16_t databaseFormatVersion = 4;

// The database holds one entry: the engine, exactly as ApprovalEngine::dump() writes it.
// Rules are a policy as a whole - half of one is not a policy - so the whole thing is
// authenticated and replaced together.
constexpr std::string_view kEngineKey = "engine";

// lock() derives its keys with PBKDF2. This secret is 32 random bytes rather than something
// a person chose, so there is no guessing to slow down; the rounds would only cost the
// service time on every start.
constexpr uint32_t kKdfIterations = 1000;

fs::path companionPath(const scl2::bytearray& payload)
{
    if (payload.size() <= 32) throw std::invalid_argument("Missing companion path");
    const auto raw = payload.subarr(32).toStdString();
    const auto path = scl2::str_to_wstr(raw);
    if (path.size() < 4 || path[1] != L':' || path[2] != L'\\' ||
        path.find_first_of(L":/*?\"<>|", 2) != std::wstring::npos ||
        path.find(L'\0') != std::wstring::npos || scl2::wstr_to_str(path) != raw ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')))
        throw std::invalid_argument("Expected an absolute local companion file path");
    fs::path file(path);
    for (const auto& part : file.relative_path())
        if (part.empty() || part.native().back() == L'.' || part.native().back() == L' ')
            throw std::invalid_argument("Invalid companion file path component");
    return file;
}

std::optional<scl2::bytearray> hashFile(const fs::path& file, bool companion)
{
    if (companion) {
        auto path = file.root_path();
        if (GetDriveTypeW(path.c_str()) != DRIVE_FIXED) return {};
        for (const auto& part : file.relative_path()) {
            path /= part;
            auto attrs = GetFileAttributesW(path.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) return {};
        }
    }
    std::ifstream input(file, std::ios::binary);
    if (!input) return {};
    scl2::sha256::stream_type hash;
    scl2::bytearray block(size_t{65536});
    while (input.read(reinterpret_cast<char*>(block.data()), block.size())) hash.update(block);
    if (!input.eof() || input.bad()) return {};
    if (input.gcount()) hash.update(block.subarr(0, input.gcount()));
    return hash.end();
}

} // namespace

void ApprovalRule::validate() const
{
    auto require = [](bool ok) {
        if (!ok) throw std::invalid_argument("Invalid condition, operator or value");
    };
    require(payload.size() <= limits::maxRulePayloadBytes);
    require(action == Action::Approve || action == Action::Deny || action == Action::RequestConfirmation);
    require(allowUpTo >= PermissionLevel::User && allowUpTo <= PermissionLevel::System);
    switch (type) {
    case Type::CompanionHashRule:
        require(etype == Op::Equal);
        companionPath(payload);
        return;
    case Type::Constant:
        require(etype == Op::Equal && payload.empty());
        return;
    case Type::DigitalSignatureRule:
    case Type::CallerPublisherRule:
    case Type::HashRule:
        require(etype == Op::Equal && payload.size() == 32);
        return;
    case Type::SessionRule:
    case Type::PermissionRule:
    case Type::ArgumentCountRule:
        require(numeric(etype) && payload.size() == sizeof(uint32_t));
        if (type == Type::PermissionRule) require(payload.as<uint32_t>() <= 2);
        return;
    case Type::DateRule:
    case Type::TimeRule:
    case Type::DateTimeRule:
    case Type::FileTimeRule: {
        require(numeric(etype));
        const auto value = payload.toStdString();
        std::tm time{};
        std::istringstream input(value);
        input >> std::get_time(&time, timeFormat(type));
        require(!input.fail());
        if (type != Type::TimeRule)
            require(std::chrono::year_month_day{std::chrono::year(time.tm_year+1900),
                std::chrono::month(time.tm_mon+1), std::chrono::day(time.tm_mday)}.ok());
        std::ostringstream canonical;
        canonical << std::put_time(&time, timeFormat(type));
        require(canonical.str() == value && time.tm_sec < 60);
        return;
    }
    case Type::SidRule:
        require(etype == Op::Equal && std::regex_match(payload.toStdString(), std::regex("S-1-[0-9]+(-[0-9]+)+")));
        return;
    case Type::ParametersRule:
        require(etype == Op::AllMatches || etype == Op::AnyMatches || etype == Op::NoneMatches);
        break;
    case Type::FullPathRule:
    case Type::DirectoryRule:
    case Type::ExecutableNameRule:
    case Type::StartupDirectoryRule:
    case Type::CallerPathRule:
    case Type::ParameterRule:
        require(etype == Op::Equal || etype == Op::Contains || etype == Op::BeginWith ||
                etype == Op::EndWith || etype == Op::RegexMatch);
        break;
    default: throw std::invalid_argument("Unsupported condition type");
    }
    require(!payload.empty() && payload.toStdString().find('\0') == std::string::npos);
    if (etype == Op::RegexMatch || type == Type::ParametersRule)
        (void)std::regex(payload.toStdString());
}

ApprovalRule ApprovalRule::create(Type type, EType etype, Action action, AllowUpTo level,
                                   const scl2::bytearray& payload)
{
    ApprovalRule node;
    node.type = type;
    node.etype = etype;
    node.action = action;
    node.allowUpTo = level;
    node.payload = payload;
    node.uid = node.order = 0;
    node.validate();
    return node;
}

Match ApprovalRule::evaluate(const ApprovalRequest& request) const
{
    if (disabled) return Match::No;
    auto finish = [this](bool matched) { return matched != negate ? Match::Yes : Match::No; };
    try {
        auto textMatch = [this](const std::string& actual) {
            auto value = payload.toStdString();
            switch (etype) {
            case Op::Equal: return actual == value;
            case Op::Contains: return actual.find(value) != std::string::npos;
            case Op::BeginWith: return actual.starts_with(value);
            case Op::EndWith: return actual.ends_with(value);
            case Op::RegexMatch: return std::regex_match(actual, std::regex(value));
            default: throw std::logic_error("Invalid string operator");
            }
        };
        switch (type) {
        case Type::Constant: return finish(true);
        case Type::DirectoryRule: return finish(textMatch(scl2::wstr_to_str(request.executable.parent_path().wstring())));
        case Type::FullPathRule: return finish(textMatch(scl2::wstr_to_str(request.executable.wstring())));
        case Type::ExecutableNameRule: return finish(textMatch(scl2::wstr_to_str(request.executable.filename().wstring())));
        case Type::StartupDirectoryRule: return request.startupDirectory.empty() ? Match::Error :
            finish(textMatch(scl2::wstr_to_str(request.startupDirectory.wstring())));
        case Type::CallerPathRule: return request.callerPath.empty() ? Match::Error : finish(textMatch(request.callerPath));
        case Type::SidRule: return request.user_sid.empty() ? Match::Error : finish(textMatch(request.user_sid));
        case Type::SessionRule: return request.session_id == 0xffffffff ? Match::Error :
            finish(compare(request.session_id, payload.as<uint32_t>(), etype));
        case Type::PermissionRule: return finish(compare(static_cast<uint32_t>(request.perm), payload.as<uint32_t>(), etype));
        case Type::ArgumentCountRule: return finish(compare(static_cast<uint32_t>(request.arguments.size()), payload.as<uint32_t>(), etype));
        case Type::ParameterRule:
            for (const auto& arg : request.arguments)
                if (textMatch(scl2::wstr_to_str(arg))) return finish(true);
            return finish(false);
        case Type::ParametersRule: {
            std::regex pattern(payload.toStdString());
            size_t count = 0;
            for (const auto& arg : request.arguments)
                if (std::regex_match(scl2::wstr_to_str(arg), pattern)) ++count;
            if (etype == Op::AllMatches) return finish(count && count == request.arguments.size());
            return finish(etype == Op::NoneMatches ? !count : count != 0);
        }
        case Type::CompanionHashRule:
        case Type::HashRule: {
            const bool extra = type == Type::CompanionHashRule;
            auto digest = hashFile(extra ? companionPath(payload) : request.executable, extra);
            if (!digest) return Match::Error;
            return finish(*digest == payload.subarr(0, 32));
        }
        case Type::DigitalSignatureRule:
        case Type::CallerPublisherRule: {
            if (type == Type::CallerPublisherRule && request.callerPath.empty()) return Match::Error;
            auto signer = scl2::windigisign::verified_publisher(type == Type::DigitalSignatureRule
                ? request.executable.wstring() : scl2::str_to_wstr(request.callerPath));
            // Absence of a trusted identity is never evidence for a negated approval.
            if (!signer) return Match::Error;
            return finish(std::memcmp(signer->data(), payload.data(), signer->size()) == 0);
        }
        case Type::DateRule:
        case Type::TimeRule:
        case Type::DateTimeRule:
        case Type::FileTimeRule: {
            using namespace std::chrono;
            auto now = system_clock::now();
            if (type == Type::FileTimeRule)
                now = time_point_cast<system_clock::duration>(clock_cast<system_clock>(fs::last_write_time(request.executable)));
            auto seconds = system_clock::to_time_t(now);
            std::tm local{};
            if (localtime_s(&local, &seconds)) return Match::Error;
            std::ostringstream formatted;
            formatted << std::put_time(&local, timeFormat(type));
            return finish(compare(formatted.str(), payload.toStdString(), etype));
        }
        default: return Match::Error;
        }
    } catch (const std::exception&) {
        return Match::Error;
    }
}

ApprovalEngine::ApprovalEngine(bool autosave)
    : ApprovalEngine(autosave, true)
{}

ApprovalEngine::ApprovalEngine(bool autosave, bool manageSingleInstanceLifecycle)
    : autosave(autosave), manageSingleInstanceLifecycle(manageSingleInstanceLifecycle)
{
    if (this->manageSingleInstanceLifecycle) {
        s_single_instance.onCreate(this); // Mark the single instance
    }
}

ApprovalEngine::~ApprovalEngine()
{
    LOGT_LOCAL("ApprovalEngine::~ApprovalEngine");
    if(autosave) {
        if(!save()) {
            logt.error() << "Failed to save ApprovalEngine data on destruction. Data may be lost.";
        }
    }

    if (manageSingleInstanceLifecycle) {
        s_single_instance.onDestroy(); // Destroy the single instance
    }
}

ApprovalEngine::RuleMap::iterator ApprovalEngine::findByUid(apprule_uid_t uid)
{
    return std::find_if(rules.begin(), rules.end(), [uid](const auto& pair) {
        return pair.second.uid == uid;
    });
}

ApprovalEngine::RuleMap::const_iterator ApprovalEngine::findByUid(apprule_uid_t uid) const
{
    return std::find_if(rules.begin(), rules.end(), [uid](const auto& pair) {
        return pair.second.uid == uid;
    });
}

apprule_uid_t ApprovalEngine::nextAvailableUid() const
{
    apprule_uid_t uid = 1;
    while (uid != 0) {
        bool used = false;
        for (const auto& [_, rule] : rules) {
            if (rule.uid == uid) {
                used = true;
                break;
            }
        }

        if (!used) {
            return uid;
        }

        ++uid;
    }

    return 0;
}

void ApprovalEngine::normalizeOrder()
{
    RuleMap normalized;
    order_t order = 1;

    for (auto& [_, rule] : rules) {
        rule.order = order;
        normalized.emplace(order, std::move(rule));
        ++order;
    }

    rules = std::move(normalized);
}

ApprovalEngine ApprovalEngine::draft() const
{
    ApprovalEngine edited(false, false);
    edited.rules = rules;
    return edited;
}

bool ApprovalEngine::commit(ApprovalEngine& edited)
{
    if (recovery || edited.manageSingleInstanceLifecycle || edited.autosave || !edited.save()) return false;
    rules.swap(edited.rules);
    return true;
}

namespace {
RuleSet decodePolicy(const scl2::bytearray& data)
{
    scl2::bytearray header = data.readBytes(sizeof(databaseMagic) - 1);
    if(std::memcmp(header.data(), databaseMagic, sizeof(databaseMagic) - 1) != 0) {
        throw std::runtime_error("not an AutoSudo rule database, or an older format");
    }

    const uint16_t formatVersion = data.read<uint16_t>();
    if (formatVersion != databaseFormatVersion)
        throw std::runtime_error("Unsupported rule database. Import an export from the previous GUI.");
    return RuleSet::load(data);
}

scl2::bytearray readAuthenticated(const fs::path& path)
{
    scl2::xkeydb::database db(path);
    if (!db.valid() || !db.needsSecret() || !db.isEncrypted())
        throw std::runtime_error("Missing or invalid encrypted rule database");
    db.unlock(keyvault::acquire(false));
    db.open(scl2::xkeydb::inst_config::NoImplicitSave);
    scl2::variant stored;
    if (!db.get(kEngineKey, stored)) throw std::runtime_error("Missing rule set");
    return stored.as_bytearray();
}

ApprovalEngine readPolicy(const fs::path& path)
{
    return ApprovalEngine::load(readAuthenticated(path));
}

// Only use authenticated, fully framed records. A bad condition invalidates its entire
// root. An ambiguous identity makes it impossible to prove which tree lost a condition.
std::vector<RuleEntry> salvageTrees(const fs::path& path, ApprovalEngine& validator)
{
    auto entries = decodePolicy(readAuthenticated(path)).rules;
    std::map<uint16_t, uint16_t> parents;
    std::map<uint16_t, std::vector<RuleEntry>> branches;
    for (const auto& r : entries)
        if (!r.uid || !parents.emplace(r.uid, r.parentUid).second)
            throw std::runtime_error("Ambiguous rule identities");
    for (auto& r : entries) {
        auto root = r.uid;
        unsigned depth = 1;
        while (parents.contains(root) && parents.at(root) && depth++ <= 32)
            root = parents.at(root);
        if (!parents.contains(root)) continue;
        if (parents.at(root)) {
            // A deep chain might still lead to a valid root. Never trim that root.
            throw std::runtime_error("Cannot safely partition rule trees");
        }
        branches[root].push_back(std::move(r));
    }
    std::vector<RuleEntry> kept;
    for (auto& [uid, branch] : branches) {
        std::string error;
        if (!validator.importRules(branch, error)) continue;
        for (auto& r : branch) {
            // A missing deny rule could otherwise turn a previously blocked request into an approval.
            if (!r.parentUid && r.action == static_cast<uint32_t>(ApprovalRule::Action::Approve))
                r.disabled = true;
            kept.push_back(std::move(r));
        }
    }
    if (kept.empty()) throw std::runtime_error("No intact rule trees");
    return kept;
}

// Verify the staged file before replacing the last usable copy.
void copyPolicy(const fs::path& from, const fs::path& to, const scl2::bytearray& expected)
{
    auto stage = to;
    stage += ".stage";
    fs::copy_file(from, stage, fs::copy_options::overwrite_existing);
    if (ApprovalEngine::dump(readPolicy(stage)) != expected)
        throw std::runtime_error("Rule snapshot changed during copy");
    scl2::replaceFile(stage, to);
}
}

bool ApprovalEngine::loadFile()
{
    LOGT_LOCAL("ApprovalEngine::loadFile");
    const auto dir = authlib::dataDirectory();
    const auto file = dir / "rules.db", backup = dir / "rules.recovery.db";
    rules.clear();
    recovery = partial = false;
    if (!fs::exists(file) && !fs::exists(backup)) {
        keyvault::acquire(true);
        return save();
    }
    try {
        rules = readPolicy(file).rules;
    } catch (const std::exception& ex) {
        logt.error() << "Failed to load " << file << ": " << ex.what();
        recovery = true;
        try {
            rules = readPolicy(backup).rules;
            return true;
        } catch (const std::exception& error) {
            logt.error() << "Recovery snapshot unavailable: " << error.what();
        }
        try {
            auto candidate = draft();
            auto kept = salvageTrees(file, candidate);
            std::string reason;
            if (!candidate.importRules(kept, reason)) throw std::runtime_error(reason);
            rules.swap(candidate.rules);
            partial = true;
            return true;
        } catch (const std::exception& error) {
            logt.error() << "No safe partial recovery: " << error.what();
            return false;
        }
    }
    // Seed or repair the snapshot even if there are no subsequent edits.
    try {
        copyPolicy(file, backup, dump(*this));
    } catch (const std::exception& ex) {
        logt.warn() << "Could not refresh recovery snapshot: " << ex.what();
    }
    return true;
}

bool ApprovalEngine::restore(const scl2::bytearray& digest)
{
    LOGT_LOCAL("ApprovalEngine::restore");
    if (!recovery || digest != scl2::sha256::hash(RuleSet{listRules()}.dump())) return false;
    try {
        const auto dir = authlib::dataDirectory();
        const auto file = dir / "rules.db";
        if (fs::exists(file)) {
            auto stamp = std::chrono::system_clock::now().time_since_epoch().count();
            fs::copy_file(file, dir / ("rules.damaged-" + std::to_string(stamp) + ".db"));
        }
        const auto backup = dir / "rules.recovery.db";
        if (partial) {
            const auto stage = dir / "rules.partial.stage";
            fs::remove(stage);
            {
                scl2::xkeydb::database db(stage);
                db.initialize();
                db.lock(keyvault::acquire(false), scl2::xkeydb::cipher_algo::aes_cbc_256, kKdfIterations);
                if (db.setValue(kEngineKey, scl2::variant(dump(*this))) != scl2::xkeydb::xkeydb_error::None)
                    throw std::runtime_error("Cannot stage recovered trees");
                db.save();
            }
            copyPolicy(stage, backup, dump(*this));
            std::error_code ignored;
            fs::remove(stage, ignored);
        }
        copyPolicy(backup, file, dump(*this));
        recovery = partial = false;
        return true;
    } catch (const std::exception& ex) {
        logt.error() << "Recovery failed: " << ex.what();
        return false;
    }
}

bool ApprovalEngine::save() const
{
    LOGT_LOCAL("ApprovalEngine::save");
    if (recovery) return false;

    try {
        const fs::path filePath = authlib::dataDirectory() / "rules.db";
        const auto data = ApprovalEngine::dump(*this);
        const auto key = keyvault::acquire(false);
        scl2::xkeydb::database db(filePath);
        if (!db.exists()) {
            db.initialize();
            db.lock(key, scl2::xkeydb::cipher_algo::aes_cbc_256, kKdfIterations);
        } else {
            if (!db.valid() || !db.needsSecret() || !db.isEncrypted())
                throw std::runtime_error("Refusing to overwrite an unprotected database");
            db.unlock(key);
            db.open(scl2::xkeydb::inst_config::NoImplicitSave);
        }
        db.clear();

        const scl2::xkeydb::xkeydb_error set = db.setValue(kEngineKey, scl2::variant(data));
        if(set != scl2::xkeydb::xkeydb_error::None) {
            logt.error() << "Failed to store the rules: " << scl2::xkeydb::database::describe(set);
            return false;
        }

        // save() replaces the file through a temporary one, so a failure here leaves the
        // previous database in place rather than half of a new one.
        db.save();
        // The active write has committed. A backup failure must not roll back memory only.
        try {
            copyPolicy(filePath, filePath.parent_path() / "rules.recovery.db", data);
        } catch (const std::exception& ex) {
            logt.warn() << "Could not refresh recovery snapshot: " << ex.what();
        }
    } catch (const std::exception& ex) {
        logt.error() << "Failed to save rules.db: " << ex.what();
        return false;
    }

    return true;
}

ApprovalResult ApprovalEngine::_evaluate(const ApprovalRequest& request, bool trace) const
{
    ApprovalResult result{};
    result.result = ApprovalResultId::RequestConfirmation;
    result.allowUpTo = PermissionLevel::User;
    if (recovery) {
        result.reason = "Recovery mode: automatic decisions suspended";
        return result;
    }
    std::map<uint16_t, std::vector<const ApprovalRule*>> children;
    for (const auto& [_, node] : rules) children[node.parentUid].push_back(&node);

    bool mismatch = false;
    auto visit = [&](auto&& self, const ApprovalRule& node, bool identified) -> Match {
        auto own = node.evaluate(request);
        if (trace) result.trace.push_back("#" + std::to_string(node.uid) +
            (node.disabled ? " disabled" : own == Match::Yes ? " match" : own == Match::No ? " no match" : " error"));
        // An unrelated hash-only rule normally fails for every other executable.
        if (identified && (node.type == Type::HashRule || node.type == Type::CompanionHashRule) && !node.negate && !node.disabled && own == Match::No)
            mismatch = true;
        if (own != Match::Yes) return own;
        if (!node.negate && node.etype == Op::Equal &&
            (node.type == Type::FullPathRule || node.type == Type::ExecutableNameRule))
            identified = true;
        auto branch = children.find(node.uid);
        if (branch == children.end()) return Match::Yes;
        for (auto child : branch->second) {
            auto sub = self(self, *child, identified);
            if (sub != Match::No) return sub;
        }
        return Match::No; // Also applies when every child was disabled.
    };

    for (auto root : children[0]) {
        mismatch = false;
        auto match = visit(visit, *root, false);
        if (match == Match::No) {
            if (mismatch && root->action == ApprovalRule::Action::Approve) result.hashMismatch = true;
            continue;
        }
        result.matchedUid = root->uid;
        if (match == Match::Error) {
            result.result = ApprovalResultId::Fail;
            result.reason = "Could not evaluate rule #" + std::to_string(root->uid);
        } else if (root->action == ApprovalRule::Action::Deny) {
            result.result = ApprovalResultId::Denied;
        } else if (root->action == ApprovalRule::Action::Approve) {
            result.allowUpTo = root->allowUpTo;
            if (request.perm <= root->allowUpTo) result.result = ApprovalResultId::Approved;
            else {
                result.insufficientLevel = true;
                result.reason = "Requested permission exceeds the rule limit";
            }
        }
        break;
    }
    return result;
}

apprule_uid_t ApprovalEngine::create(ApprovalRule::Type type, ApprovalRule::EType etype,
                            ApprovalRule::Action action, PermissionLevel allowUpTo, const scl2::bytearray &payload,
                            std::optional<order_t> insertAt)
{
    LOGT_LOCAL("ApprovalEngine::create");
    if (rules.size() >= limits::maxRules) throw std::length_error("Rule limit");
    if (type == Type::CompanionHashRule) throw std::invalid_argument("Companion hashes require a path parent");
    ApprovalRule rule = ApprovalRule::create(type, etype, action, allowUpTo, payload);

    // Assign a uid to the rule. We simply use the smallest available integer.
    // We will switch to a distrubution-based uid assignment if we are going
    // to have hundreds of rules, but now just scan.

    apprule_uid_t uid = nextAvailableUid();

    // Uid is 0 means that it overflowed and we have no available uid to assign.
    // This is pretty unlikely to happen, but we should have a check just in case.
    if(uid == 0) {
        logt.error() << "Failed to create rule: no available uid";
        throw std::runtime_error("Failed to create rule: no available uid");
    }

    rule.uid = uid;

    normalizeOrder();

    order_t targetOrder;
    if (insertAt.has_value()) {
        targetOrder = *insertAt;
        order_t maxInsert = static_cast<order_t>(rules.size() + 1);
        if (targetOrder < 1) targetOrder = 1;
        if (targetOrder > maxInsert) targetOrder = maxInsert;
    } else {
        targetOrder = static_cast<order_t>(rules.size() + 1);
    }

    RuleMap rebuilt;
    order_t outOrder = 1;
    bool inserted = false;

    for (auto& [_, existing] : rules) {
        if (!inserted && outOrder == targetOrder) {
            rule.order = outOrder;
            rebuilt.emplace(outOrder, std::move(rule));
            ++outOrder;
            inserted = true;
        }

        existing.order = outOrder;
        rebuilt.emplace(outOrder, std::move(existing));
        ++outOrder;
    }

    if (!inserted) {
        rule.order = outOrder;
        rebuilt.emplace(outOrder, std::move(rule));
    }

    rules = std::move(rebuilt);

    if(autosave && !save()) logt.error() << "Failed to save approval rules after creation. Data may be lost.";
    
    return uid;
}

bool ApprovalEngine::modify(apprule_uid_t uid, ApprovalRule::Type type, ApprovalRule::EType etype,
                            ApprovalRule::Action action, PermissionLevel allowUpTo, const scl2::bytearray &payload,
                            std::optional<order_t> moveToOrder)
{
    LOGT_LOCAL("ApprovalEngine::modify");
    ApprovalRule newRule = ApprovalRule::create(type, etype, action, allowUpTo, payload);

    auto it = findByUid(uid);
    if(it == rules.end()) {
        return false; // No such rule
    }

    order_t oldOrder = it->second.order;
    newRule.name = it->second.name;
    newRule.parentUid = it->second.parentUid;
    newRule.disabled = it->second.disabled;
    newRule.negate = it->second.negate;
    newRule.uid = uid;
    newRule.order = oldOrder;
    // A primitive edit must not invalidate a companion condition elsewhere in the tree.
    if (type == Type::CompanionHashRule || it->second.type == Type::FullPathRule) {
        auto candidate = listRules();
        for (auto& r : candidate) if (r.uid == uid) {
            r.type = static_cast<uint16_t>(type);
            r.etype = static_cast<uint8_t>(etype);
            r.payload = payload;
        }
        std::string reason;
        if (!draft().importRules(candidate, reason)) return false;
    }
    rules[oldOrder] = std::move(newRule);

    if (moveToOrder.has_value()) {
        if (!moveTo(uid, *moveToOrder)) {
            return false;
        }
    }

    if(autosave && !save()) logt.error() << "Failed to save approval rules after modification. Data may be lost.";
    return true;
}

bool ApprovalEngine::remove(apprule_uid_t uid)
{
    LOGT_LOCAL("ApprovalEngine::remove");

    auto it = findByUid(uid);
    if(it == rules.end()) {
        return false; // No such rule
    }
    std::set<uint16_t> removed{uid};
    bool changed;
    do {
        changed = false;
        for (const auto& [_, node] : rules)
            if (removed.contains(node.parentUid)) changed |= removed.insert(node.uid).second;
    } while (changed);
    std::erase_if(rules, [&](const auto& pair) { return removed.contains(pair.second.uid); });
    normalizeOrder();

    if(autosave && !save()) logt.error() << "Failed to save approval rules after removal. Data may be lost.";
    return true;
}

bool ApprovalEngine::moveTo(apprule_uid_t uid, order_t targetOrder)
{
    LOGT_LOCAL("ApprovalEngine::moveTo");

    auto it = findByUid(uid);
    if (it == rules.end()) {
        return false;
    }

    normalizeOrder();
    it = findByUid(uid);

    order_t currentOrder = it->second.order;
    order_t maxOrder = static_cast<order_t>(rules.size());

    if (targetOrder < 1) targetOrder = 1;
    if (targetOrder > maxOrder) targetOrder = maxOrder;

    if (targetOrder == currentOrder) {
        return true;
    }

    ApprovalRule movingRule = std::move(it->second);
    rules.erase(it);

    RuleMap rebuilt;
    order_t outOrder = 1;
    bool inserted = false;

    for (auto& [_, rule] : rules) {
        if (!inserted && outOrder == targetOrder) {
            movingRule.order = outOrder;
            rebuilt.emplace(outOrder, std::move(movingRule));
            ++outOrder;
            inserted = true;
        }

        rule.order = outOrder;
        rebuilt.emplace(outOrder, std::move(rule));
        ++outOrder;
    }

    if (!inserted) {
        movingRule.order = outOrder;
        rebuilt.emplace(outOrder, std::move(movingRule));
    }

    rules = std::move(rebuilt);
    if(autosave && !save()) logt.error() << "Failed to save approval rules after move. Data may be lost.";
    return true;
}

bool ApprovalEngine::moveUp(apprule_uid_t uid)
{
    auto it = findByUid(uid);
    if (it == rules.end()) return false;
    if (it->second.order <= 1) return true;
    return moveTo(uid, static_cast<order_t>(it->second.order - 1));
}

bool ApprovalEngine::moveDown(apprule_uid_t uid)
{
    auto it = findByUid(uid);
    if (it == rules.end()) return false;
    order_t maxOrder = static_cast<order_t>(rules.size());
    if (it->second.order >= maxOrder) return true;
    return moveTo(uid, static_cast<order_t>(it->second.order + 1));
}

bool ApprovalEngine::importRules(const std::vector<RuleEntry> &incoming, std::string &reason)
{
    LOGT_LOCAL("ApprovalEngine::importRules");

    if(incoming.size() > limits::maxRules) {
        reason = "more rules than the limit allows";
        return false;
    }

    // The order the file lists them in is the order they end up in: the numbers are ours to
    // hand out, and the map the engine keeps is keyed by them.
    std::vector<RuleEntry> ordered = incoming;
    std::stable_sort(ordered.begin(), ordered.end(),
                     [](const RuleEntry& left, const RuleEntry& right) { return left.order < right.order; });

    RuleMap imported;
    std::map<uint16_t, uint16_t> parents;
    std::set<uint16_t> positions;
    order_t order = 1;

    try {
        for(const RuleEntry& entry : ordered) {
            if(entry.uid == 0) {
                reason = "a rule without a uid";
                return false;
            }

            if (!entry.order || !positions.insert(entry.order).second || entry.name.size() > 256 ||
                entry.name.find('\0') != std::string::npos)
                throw std::invalid_argument("Invalid rule name or duplicate/zero order");
            if(!parents.emplace(entry.uid, entry.parentUid).second) {
                reason = "two rules with uid " + std::to_string(entry.uid);
                return false;
            }

            // create() checks the field values against the ones this build defines and the
            // payload against the limit - the same checks a rule arriving over the control
            // channel goes through, because this is another way to put one there.
            ApprovalRule rule = ApprovalRule::create(
                static_cast<ApprovalRule::Type>(entry.type),
                static_cast<ApprovalRule::EType>(entry.etype),
                static_cast<ApprovalRule::Action>(entry.action),
                entry.allowUpTo,
                entry.payload);

            rule.parentUid = entry.parentUid;
            rule.name = entry.name;
            rule.negate = entry.negate;
            rule.disabled = entry.disabled;
            rule.uid = entry.uid;
            rule.order = order;
            imported.emplace(order, std::move(rule));
            ++order;
        }
        std::set<uint16_t> paths, companions;
        for (const auto& [_, r] : imported) {
            if (r.type == Type::FullPathRule && r.etype == Op::Equal && !r.negate) paths.insert(r.uid);
            if (r.type == Type::CompanionHashRule) companions.insert(r.uid);
        }
        for (auto [uid, parent] : parents) {
            bool identified = false;
            unsigned depth = 1;
            while (parent) {
                if (parent == uid || ++depth > 32)
                    throw std::invalid_argument("Cyclic rule tree or depth greater than 32");
                if (!parents.contains(parent)) throw std::invalid_argument("Missing parent rule");
                identified |= paths.contains(parent);
                parent = parents.at(parent);
            }
            if (companions.contains(uid) && !identified)
                throw std::invalid_argument("Companion hash requires an exact target path ancestor");
        }
    } catch(const std::exception& ex) {
        reason = ex.what();
        return false;
    }

    rules = std::move(imported);

    logt.info() << "Imported " << rules.size() << " rules, replacing what was there.";

    if(autosave) {
        save();
    }

    reason.clear();
    return true;
}

std::vector<RuleEntry> ApprovalEngine::listRules() const
{
    std::vector<RuleEntry> output;
    output.reserve(rules.size());

    for (const auto& [order, rule] : rules) {
        RuleEntry entry;
        entry.name = rule.name;
        entry.disabled = rule.disabled;
        entry.negate = rule.negate;
        entry.parentUid = rule.parentUid;
        entry.uid = rule.uid;
        entry.order = order;
        entry.type = static_cast<uint16_t>(rule.type);
        entry.etype = static_cast<uint8_t>(rule.etype);
        entry.action = static_cast<uint32_t>(rule.action);
        entry.allowUpTo = rule.allowUpTo;
        entry.payload = rule.payload;
        output.push_back(std::move(entry));
    }

    return output;
}

ApprovalEngine ApprovalEngine::load(const scl2::bytearray &data)
{
    LOGT_LOCAL("ApprovalEngine::load");
    ApprovalEngine engine(false, false);

    auto entries = decodePolicy(data);
    std::string reason;
    if (!engine.importRules(entries.rules, reason)) throw std::runtime_error(reason);
    return engine;
}

scl2::bytearray ApprovalEngine::dump(const ApprovalEngine& engine)
{
    scl2::bytearray data;
    data.append(reinterpret_cast<const std::byte*>(databaseMagic), sizeof(databaseMagic) - 1);
    data.append<uint16_t>(databaseFormatVersion);
    data.append(RuleSet{engine.listRules()}.dump());
    return data;
}

ApprovalRequest protToRequest(const AutoSudoRequest &ctx)
{
    ApprovalRequest req;

    req.executable = ctx.executableFullPath;
    req.startupDirectory = ctx.workingDirectory;
    req.arguments = ctx.arguments;

    req.perm = ctx.requestedPermissionLevel;

    req.session_id = ctx.targetSessionId;
    return req;
}
