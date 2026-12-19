#pragma once

#include <stdint.h>
#include <filesystem>
#include <string>
#include <vector>
#include <map>
#include <optional>
#include <regex>
#include <limits>

#include <SharedCppLib2/api.hpp>
#include <SharedCppLib2/bytearray.hpp>
#include <SharedCppLib2/stringlist.hpp>
#include <SharedCppLib2/platform.hpp>
#include <SharedCppLib2/singleinst.hpp>

#include <SharedCppLib2/typemask.hpp>

#include "protocol.hpp"
#include "defs.hpp"

namespace fs = std::filesystem;

typedef uint16_t apprule_uid_t;
typedef uint16_t order_t; // For rule ordering

enum class ApprovalResultId : uint8_t {
    Denied = 0, Approved = 1, RequestConfirmation = 2,
    Fail = 255 // Evaluation failed (e.g. due to invalid rule configuration), treated as Denied by the caller.
};

struct ApprovalRequest {
    fs::path executable;
    fs::path startupDirectory;
    scl2::wstringlist arguments;
    PermissionLevel perm; // The permission level requested by this process creation request.

    uint32_t session_id; // Session id
    std::string user_sid;
    std::string callerPath;

    // std::vector<std::wstring> environmentVariables; // Environment variables in the form of "KEY=VALUE"

};

struct ApprovalResult {
    ApprovalResultId result;
    PermissionLevel allowUpTo;
    std::vector<std::string> trace;
    uint16_t matchedUid = 0;
    bool hashMismatch = false;
    bool insufficientLevel = false;
    std::optional<std::string> reason; // Optional reason for the decision, useful for logging and debugging.
};

// A single rule object.
class ApprovalRule {
    friend class ApprovalEngine; // Only the engine can create and modify rules.
public:
    ApprovalRule() = default;
    ~ApprovalRule() = default;

    enable_copy_move(ApprovalRule)

    using Type = AutoSudoSdk::Rule::Type;
    using EType = AutoSudoSdk::Rule::EType;
    using Action = AutoSudoSdk::Rule::Action;
    enum class Match { No, Yes, Error };

    using AllowUpTo = PermissionLevel;

    Match evaluate(const ApprovalRequest& request) const;

private:
    uint16_t parentUid = 0;
    std::string name;
    bool negate = false;
    bool disabled = false;
    void validate() const;
    static ApprovalRule create(Type type, EType etype, Action action, AllowUpTo allowUpTo, const scl2::bytearray& payload);

private:
    Type type;
    EType etype;
    Action action; // If matched, the action is taken.
    AllowUpTo allowUpTo; // The permission level that this rule can approve up to. Only meaningful when action is Approve or RequestConfirmation.
    apprule_uid_t uid;
    order_t order; // The order of this rule in the evaluation. Lower order means higher priority.

    scl2::bytearray payload; // The actual rule data, which is interpreted according to the type.
};


// Rule engine (2nd layer approval model), which contains multiple rules and a combination logic.
class ApprovalEngine {
    friend class ApprovalRule;
public:
    SINGLE_INSTANCE(ApprovalEngine)

    ApprovalEngine(bool autosave = true);
    ~ApprovalEngine();

    // Edits are applied on an isolated copy while the service holds the engine mutex.
    ApprovalEngine draft() const;
    bool commit(ApprovalEngine& edited);
    bool loadFile();
    bool partialRecovery() const { return partial; }
    bool recovering() const { return recovery; }
    bool restore(const scl2::bytearray& digest);
    bool save() const;

    si_static_access(evaluate, _evaluate)

    inline bool isAutoSave() const { return autosave; }
    inline void setAutoSave(bool enable) { autosave = enable; }

    apprule_uid_t create(ApprovalRule::Type type, ApprovalRule::EType etype, ApprovalRule::Action action,
                         PermissionLevel allowUpTo, const scl2::bytearray& payload,
                         std::optional<order_t> insertAt = std::nullopt);
    bool modify(apprule_uid_t uid, ApprovalRule::Type type, ApprovalRule::EType etype,
                ApprovalRule::Action action, PermissionLevel allowUpTo, const scl2::bytearray& payload,
                std::optional<order_t> moveToOrder = std::nullopt);
    bool remove(apprule_uid_t uid);

    /// Replace every rule with `rules`, keeping the uids they carry.
    ///
    /// An import is the policy as a whole, so it is applied as a whole: every rule is checked
    /// first and the set is swapped only when all of them pass. The uids stay the ones the
    /// file named, because a uid is what anything referring to a rule refers to it by; the
    /// order the file lists them in is the order they end up in, and the numbers themselves
    /// are handed out here. `reason` says why a set was refused.
    bool importRules(const std::vector<RuleEntry>& incoming, std::string& reason);

    bool moveTo(apprule_uid_t uid, order_t targetOrder);
    bool moveUp(apprule_uid_t uid);
    bool moveDown(apprule_uid_t uid);

    std::vector<RuleEntry> listRules() const;

private:
    std::map<order_t, ApprovalRule> rules; // The actual rules, indexed by order.

    bool recovery = false;
    bool partial = false;
    bool autosave; // Trigger save() after every modification, to avoid data loss. Can be turned off for batch modifications.
    bool manageSingleInstanceLifecycle;

    // Header content (standalone rules)
    
    // Default operation for requests that do not match any rule.
    ApprovalRule::Action defaultAction = ApprovalRule::Action::RequestConfirmation;


private:
    ApprovalEngine(bool autosave, bool manageSingleInstanceLifecycle);

    using RuleMap = std::map<order_t, ApprovalRule>;
    RuleMap::iterator findByUid(apprule_uid_t uid);
    RuleMap::const_iterator findByUid(apprule_uid_t uid) const;
    apprule_uid_t nextAvailableUid() const;
    void normalizeOrder();

private:
    ApprovalResult _evaluate(const ApprovalRequest& request, bool trace = false) const;

public:
    static ApprovalEngine load(const scl2::bytearray& data);
    static scl2::bytearray dump(const ApprovalEngine& engine);
};


ApprovalRequest protToRequest(const AutoSudoRequest& request);