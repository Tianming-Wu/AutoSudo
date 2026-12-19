/*
    Shared definitions for the project.
*/

#pragma once

#include <cstdint>

// This will later be used for compatibility check, and the server should
// reject any requests from clients with different protocol version.
// Version-wide protocol compatibility is not in the plan, and will not be
// the case under any circumstances.
// 3 -> 4: a request starts with this version byte, the length prefixes in a
//         request are explicit uint32_t (they used to follow the machine
//         word, so a 32-bit client and a 64-bit service disagreed), rule
//         operations moved to the control pipe, and rules.db grew a header.
// 5: publisher-bound signature rules require SDK 3.
// 6: ordered condition trees and administrative previews.
#define PROTOCOL_VERSION (6)

enum class PermissionLevel : int {
    User = 0, Admin = 1, System = 2,
    Custom = 3,
    NotFound = -1
};

enum class ClientRequestType : uint8_t {
    ExecuteCommand = 0, // 执行命令请求
    ServiceMgrCommand = 1, // 服务管理请求（仅包含需要由服务处理的部分）
    RuleEngineCommand = 2, // 规则引擎相关
};

// The two channels of the service.
//
// The execution channel is what the product is for: it must accept requests from
// any process on the machine, and the approval that follows is the only gate.
// The control channel carries rule operations, which change that gate - so it is
// created for Administrators and LocalSystem only, and the service checks the
// caller's token again on every connection.
// A debug build listens on names of its own.
//
// The pipe is what keeps a name to one server (start() claims it), so an installed service and
// a debug run cannot both sit on the same name - and without this, testing a debug build on a
// machine that has the service installed would have them fight over it, with the operating
// system handing each client to whichever it liked. Clients are built in the same
// configuration, so both ends move together.
//
#ifdef _DEBUG
inline constexpr const char* execPipeName = R"(\\.\pipe\__dbg__AutoSudoPipe)";
inline constexpr const char* controlPipeName = R"(\\.\pipe\__dbg__AutoSudoPipeCtl)";
#else
inline constexpr const char* execPipeName = R"(\\.\pipe\AutoSudoPipe)";
inline constexpr const char* controlPipeName = R"(\\.\pipe\AutoSudoPipeCtl)";
#endif

// Limits a message off the wire is held to. A sender that exceeds one is refused,
// not truncated: it is either not one of ours or broken, and guessing which is not
// worth the risk on a service that runs as SYSTEM.
namespace limits {
inline constexpr uint32_t maxRequestBytes = 64 * 1024;      // one message from a client
inline constexpr uint32_t maxRulePayloadBytes = 32 * 1024;  // the payload of one rule
inline constexpr uint32_t maxPathChars = 4096;              // a path or directory in a request
inline constexpr uint32_t maxArguments = 256;               // arguments in one execution request
inline constexpr uint32_t maxArgumentChars = 32 * 1024;     // one argument
inline constexpr uint32_t maxRules = 4096;                  // rules in one database or response
inline constexpr uint32_t maxRuleBytes = 48 * 1024;         // one serialized rule
}


// Service management operations
// (Relavant logic not implemented)
enum class ServiceMgrOperation : uint16_t {
    Stop = 1,
    StopServing = 150, // 临时禁止任何请求通过
    ResumeServing = 151, // 恢复服务
    GetStatus = 200,
};


// Rule engine operations
enum class RuleEngineOperation : uint16_t {
    Create = 0,
    Modify = 5,
    Delete = 10,
    Move = 15,
    Evaluate = 21,
    Restore = 22,
    List = 20,
    Import = 25, // replace every rule with the ones the request carries, uids included
};
namespace AutoSudoSdk::Rule {
enum class Type : uint16_t {
    Constant = 1, // A constant rule that always returns the same result.
    DirectoryRule = 2, // Decide based on the directory of the executable.
    FullPathRule = 3, // Decide based on the full path of the executable.
    ExecutableNameRule = 4, // Decide based on the file name of the executable.
    StartupDirectoryRule = 5, // Decide based on the startup directory of the process.
    SidRule = 6, // Decide based on the user SID.
    SessionRule = 7, // Decide based on the session id.
    ParameterRule = 8, // Decide based on the parameters of the process.
    ParametersRule = 9, // Decide based on the parameters of the process.
    DateRule = 12, // Decide based on the current date and time.
    TimeRule = 13, // Decide based on the current time.
    DateTimeRule = 14, // Decide based on the current date and time.
    FileTimeRule = 15, // Decide based on the last modified time of the executable.
    HashRule = 16, // Decide based on the hash of the executable.
    CallerPathRule = 20,
    CallerPublisherRule = 21,
    PermissionRule = 22,
    ArgumentCountRule = 23,
    CompanionHashRule = 24, // 32 digest bytes followed by the absolute UTF-8 path.
    DigitalSignatureRule = 19, // 18 retired. Payload is a verified publisher SPKI SHA-256.
};

enum class EType : uint8_t {
    Equal = 0,
    Contains = 2,
    BeginWith = 4,
    EndWith = 6,
    RegexMatch = 8,

    Greater = 10, GreaterEqual = 11, Less = 12, LessEqual = 13, // For numeric types only

    NoneMatches = 20, AllMatches = 21, AnyMatches = 22,  // For multiple-keys rules only, which only accepts regex.
};

enum class Action : uint32_t {
    Approve = 1,
    Deny = 2,
    RequestConfirmation = 6
};


}
