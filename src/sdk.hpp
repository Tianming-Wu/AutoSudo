/*
    SDK Header for AutoSudo Project.
*/

#pragma once

#include <SharedCppLib2/platform.hpp>

#include "protocol.hpp"
#include "rule_client.hpp"

namespace AutoSudoSdk {

// Create helper functions

uint16_t CreateConstantRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo);
uint16_t CreateDirectoryRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo, const fs::path& value);
uint16_t CreateFullPathRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo, const fs::path& value);
uint16_t CreateExecutableNameRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo, const std::string& value);
uint16_t CreateStartupDirectoryRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo, const fs::path& value);
uint16_t CreateSidRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo, const std::string& value);
uint16_t CreateSessionRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo, unsigned int value);
uint16_t CreateParameterRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo, const std::string& value);
uint16_t CreateParametersRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo, const std::string& value);
uint16_t CreateHashRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo, const std::string& value);

uint16_t CreateDigitalSignatureRule(Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo, const std::string& publisherHex);

bool IsServiceAvailable(uint32_t timeoutMs = 1000);
bool TryListRules(std::vector<RuleEntry>& outRules);

bool ModifyRule(uint16_t uid, Rule::Type type, Rule::EType etype, Rule::Action action,
                PermissionLevel allowUpTo, const scl2::bytearray& payload,
                std::optional<uint16_t> moveToOrder = std::nullopt);
bool ModifyConstantRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                        std::optional<uint16_t> moveToOrder = std::nullopt);
bool ModifyDirectoryRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                         const fs::path& value, std::optional<uint16_t> moveToOrder = std::nullopt);
bool ModifyFullPathRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                        const fs::path& value, std::optional<uint16_t> moveToOrder = std::nullopt);
bool ModifyExecutableNameRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                              const std::string& value, std::optional<uint16_t> moveToOrder = std::nullopt);
bool ModifyStartupDirectoryRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                                const fs::path& value, std::optional<uint16_t> moveToOrder = std::nullopt);
bool ModifySidRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                   const std::string& value, std::optional<uint16_t> moveToOrder = std::nullopt);
bool ModifySessionRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                       unsigned int value, std::optional<uint16_t> moveToOrder = std::nullopt);
bool ModifyParameterRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                         const std::string& value, std::optional<uint16_t> moveToOrder = std::nullopt);
bool ModifyParametersRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                          const std::string& value, std::optional<uint16_t> moveToOrder = std::nullopt);

bool ModifyHashRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                    const std::string& value, std::optional<uint16_t> moveToOrder = std::nullopt);

bool ModifyDigitalSignatureRule(uint16_t uid, Rule::EType etype, Rule::Action action, PermissionLevel allowUpTo,
                                const std::string& publisherHex, std::optional<uint16_t> moveToOrder = std::nullopt);

std::vector<RuleEntry> ListRules();
bool MoveRule(uint16_t uid, uint16_t targetOrder);
bool DeleteRule(uint16_t uid);
bool ReorderRulesByUidOrder(const std::vector<uint16_t>& orderedUids);

// Whole-set import and export.
//
// The caller hands over a path and nothing else; the file is read and written here, by the
// process the user is running. That is deliberate - a service that wrote to a path a client
// named would be an arbitrary file write as LocalSystem.
//
// The file is one opaque blob: base64 of the compact JSON, so the enum values in it are
// numbers and a rule's payload survives whatever bytes it holds. It is not meant to be edited
// by hand. `error`, when given, receives what went wrong.

bool ExportRules(const fs::path& file, std::string* error = nullptr);
// Decode an export locally. A service must still validate its policy before applying it.
bool ReadRules(const fs::path& file, std::vector<RuleEntry>& out, std::string* error = nullptr);
bool ImportRules(const fs::path& file, std::string* error = nullptr);

// The failure a RuleClient reports, in a sentence a person can act on. It lives here rather than at
// each call site so that the CLI, the GUI and the SDK's own file functions say the same thing.
std::string describeFailure(RuleClient::Failure failure);


// Helper functions for Combobox usage
std::vector<std::pair<std::string, Rule::EType>> getAvailableETypes(Rule::Type type);


// Read helper functions to translate payload into human-readable format.
std::string ParseRulePayload(Rule::Type type, const scl2::bytearray& payload);
std::string ParseRulePayload(const RuleEntry& rule);

// Update helper functions


} // namespace AutoSudoSdk