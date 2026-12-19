/*
    Whole-set import and export of the approval rules.

    The caller - the GUI, or anything else using the SDK - hands over a path and nothing else,
    and the file work happens here, in the process the user is running. The service is never
    asked to touch a path: it runs as LocalSystem, and writing wherever a client pointed would
    be an arbitrary file write as LocalSystem.

    The file is one opaque blob: base64 of the compact JSON. Two reasons for that shape:

      * the enum values in it are numbers and a payload is base64, so nothing in it invites
        being edited by hand - the policy is edited where it is checked
      * a rule's payload is bytes (a path in whatever encoding it was written in, a hash), and
        base64 is what keeps them intact through a text file

    Import replaces the whole set in one request, and the service applies it with one save, so
    a failure part way through cannot leave half a policy behind.

    The layout, for anyone who has to look at one:

      { "kind": "AutoSudo rules", "format": 3,
        "rules": [ { "uid": 1, "order": 1, "type": 19, "etype": 0, "action": 1,
                     "allowUpTo": 1, "payload": "base64:..." }, ... ] }
*/

#include "sdk.hpp"

#include <SharedCppLib2/bytearray.hpp>
#include <SharedCppLib2/json.hpp>
#include <SharedCppLib2/string.hpp>
#include <SharedCppLib2/logt.hpp>

#include <fstream>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

namespace AutoSudoSdk {

namespace {

constexpr const char* kRulesKind = "AutoSudo rules";
constexpr int64_t kRulesFormat = 3;

std::string pathText(const fs::path& file)
{
    return scl2::wstr_to_str(file.wstring());
}

} // namespace

std::string describeFailure(RuleClient::Failure failure)
{
    switch (failure) {
    case RuleClient::Failure::NotReached:
        return "Could not connect to the AutoSudo service. Check that the service is running "
               "and that this application has administrator privileges.";
    case RuleClient::Failure::SilentRefusal:
        return "The rule request failed without a response from the AutoSudo service.";
    case RuleClient::Failure::UnreadableAnswer:
        return "Could not read the response from the AutoSudo service.";
    case RuleClient::Failure::None:
    default:
        return "The rule operation failed.";
    }
}

namespace {

scl2::json rulesToDocument(const std::vector<RuleEntry>& rules)
{
    scl2::json_value list;
    list.clear_as_array();

    for (const RuleEntry& rule : rules) {
        scl2::json_value entry;
        entry.clear_as_object();

        entry["name"] = scl2::json_value(rule.name);
        entry["parentUid"] = scl2::json_value(static_cast<int64_t>(rule.parentUid));
        entry["flags"] = scl2::json_value(static_cast<int64_t>(rule.negate + 2 * rule.disabled));
        entry["uid"] = scl2::json_value(static_cast<int64_t>(rule.uid));
        entry["order"] = scl2::json_value(static_cast<int64_t>(rule.order));
        entry["type"] = scl2::json_value(static_cast<int64_t>(rule.type));
        entry["etype"] = scl2::json_value(static_cast<int64_t>(rule.etype));
        entry["action"] = scl2::json_value(static_cast<int64_t>(rule.action));
        entry["allowUpTo"] = scl2::json_value(static_cast<int64_t>(rule.allowUpTo));
        // The json extension's "base64:..." string: a payload is bytes, not text.
        entry["payload"] = scl2::json_value(scl2::bytearray(rule.payload));

        list.push_back(std::move(entry));
    }

    scl2::json document;
    document.clear_as_object();
    document["kind"] = scl2::json_value(std::string(kRulesKind));
    document["format"] = scl2::json_value(kRulesFormat);
    document["rules"] = std::move(list);

    return document;
}

bool documentToRules(const scl2::json& document, std::vector<RuleEntry>& out, std::string& error)
{
    LOGT_LOCAL("documentToRules");
    if (!document.is_object() || !document.has_key("kind") || !document.has_key("rules")) {
        error = "The file is not a valid AutoSudo rules file.";
        return false;
    }

    if (document.at("kind").as_string() != kRulesKind) {
        error = "Unrecognized rules file type: " + document.at("kind").as_string();
        return false;
    }

    if (!document.has_key("format") || !document.at("format").is_int()) {
        error = "Missing rules file version.";
        return false;
    }
    const int64_t format = document.at("format").as_int();
    if (format != 1 && format != 2 && format != kRulesFormat) {
        error = "Unsupported rules file format version " + std::to_string(format)
              + ". Expected version " + std::to_string(kRulesFormat) + ".";
        return false;
    }

    const std::vector<scl2::json_value>& list = document.at("rules").as_array();
    if (list.size() > limits::maxRules) {
        error = "The number of rules in the file exceeds the limit.";
        return false;
    }

    for (const scl2::json_value& entry : list) {
        if (!entry.is_object()) {
            error = "Each rule in the file must be a JSON object.";
            return false;
        }

        RuleEntry rule;
        auto field = [&](const char* key, int64_t maximum) {
            if (!entry.at(key).is_int()) throw std::invalid_argument("Expected an integer rule field");
            auto n = entry.at(key).as_int();
            if (n < 0 || n > maximum) throw std::invalid_argument("Rule field out of range");
            return static_cast<uint16_t>(n);
        };
        rule.uid = field("uid", 65535);
        rule.order = field("order", 65535);
        rule.type = field("type", 65535);
        rule.etype = static_cast<uint8_t>(field("etype", 255));
        rule.action = field("action", 6);
        rule.allowUpTo = static_cast<PermissionLevel>(field("allowUpTo", 2));
        if (format == 3) {
            rule.name = entry.at("name").as_string();
            rule.parentUid = field("parentUid", 65535);
            auto flags = field("flags", 3);
            rule.negate = flags & 1;
            rule.disabled = flags & 2;
        } else {
            if (entry.has_key("parentUid") || entry.has_key("flags"))
                throw std::invalid_argument("Tree fields in a legacy export");
            if (rule.action == 3) {
                rule.disabled = true;
                rule.action = 6;
            }
            if (rule.etype <= 9 && rule.etype % 2) {
                rule.negate = true;
                --rule.etype;
            }
        }
        if (format == 1 && rule.type == 18) {
            logt.warn() << "Skipping legacy signature rule uid " << rule.uid;
            continue;
        }
        if (format == 1 && rule.type == 19) {
            error = "Publisher rules require format 2.";
            return false;
        }
        if (entry.has_key("payload")) {
            rule.payload = entry.at("payload").as_bytearray();
        }

        out.push_back(std::move(rule));
    }

    return true;
}

} // namespace

bool ExportRules(const fs::path& file, std::string* error)
{
    LOGT_LOCAL("AutoSudoSdk::ExportRules");

    std::vector<RuleEntry> rules;
    RuleClient client;
    if (!client.listRules(rules)) {
        if (error != nullptr) {
            *error = describeFailure(client.failure());
        }
        return false;
    }

    const std::string compact = rulesToDocument(rules).toCompactString();
    const std::string blob = scl2::bytearray(compact).toBase64();
    const std::string path = pathText(file);

    std::ofstream out(file, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        if (error != nullptr) {
            *error = "could not open " + path + " for writing";
        }
        return false;
    }

    out.write(blob.data(), static_cast<std::streamsize>(blob.size()));
    out.flush();
    const bool written = out.good();
    out.close();

    if (!written) {
        if (error != nullptr) {
            *error = "could not write " + path;
        }
        return false;
    }

    logt.info() << "Exported " << rules.size() << " rule(s) to " << path;
    return true;
}

bool ReadRules(const fs::path& file, std::vector<RuleEntry>& out, std::string* error)
{
    LOGT_LOCAL("AutoSudoSdk::ReadRules");

    const std::string path = pathText(file);

    std::ifstream in(file, std::ios::binary);
    if (!in.is_open()) {
        if (error != nullptr) {
            *error = "could not open " + path;
        }
        return false;
    }

    const std::string blob((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();

    if (blob.empty()) {
        if (error != nullptr) {
            *error = path + " is empty";
        }
        return false;
    }

    std::vector<RuleEntry> rules;

    try {
        const scl2::json document =
            scl2::json::fromString(scl2::bytearray::fromBase64(blob).toStdString());

        std::string parseError;
        if (!documentToRules(document, rules, parseError)) {
            if (error != nullptr) {
                *error = parseError;
            }
            return false;
        }
    } catch (const std::exception& ex) {
        if (error != nullptr) {
            *error = "could not read " + path + ": " + ex.what();
        }
        return false;
    }

    out = std::move(rules);
    return true;
}

bool ImportRules(const fs::path& file, std::string* error)
{
    std::vector<RuleEntry> rules;
    return ReadRules(file, rules, error) && RuleClient().importRules(rules, error);
}

} // namespace AutoSudoSdk
