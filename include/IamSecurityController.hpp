// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        IamSecurityController.hpp
 * @brief       Access control for service calls: a policy names a principal, a
 *              service, a method (or all methods) and the allowed actions. Calls
 *              without a matching policy are denied before they reach the event
 *              dispatch. Every decision is written to an audit log. Roles are
 *              stored with a policy and do not take part in the decision.
 *              Zero dynamic allocation; all tables have a fixed size.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, POSIX, UN R155
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#ifndef NORXS_SOA_IAMSECURITYCONTROLLER_HPP
#define NORXS_SOA_IAMSECURITYCONTROLLER_HPP

#include "SoaServiceManager.hpp"
#include <cstdint>
#include <array>
#include <atomic>

namespace norxs {
namespace soa {

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

static constexpr std::uint8_t  kMaxPolicies        = 64U;
static constexpr std::uint8_t  kMaxRoles           = 16U;
static constexpr std::uint8_t  kMaxAuditLogEntries  = 128U;
static constexpr std::uint32_t kInvalidPrincipal   = 0xFFFFFFFFU;

// ---------------------------------------------------------------------------
// Access action bitmask
// ---------------------------------------------------------------------------

enum class AccessAction : std::uint8_t {
    kNone      = 0x00U,
    kRead      = 0x01U,
    kWrite     = 0x02U,
    kExecute   = 0x04U,
    kAdmin     = 0x08U,
    kAll       = 0x0FU
};

constexpr AccessAction operator|(AccessAction lhs, AccessAction rhs) noexcept {
    return static_cast<AccessAction>(
        static_cast<std::uint8_t>(lhs) | static_cast<std::uint8_t>(rhs));
}

/// True only if every requested action is granted. A request for no action or
/// for an unknown action bit is not granted.
constexpr bool HasAction(AccessAction granted, AccessAction requested) noexcept {
    return (requested != AccessAction::kNone) &&
           ((static_cast<std::uint8_t>(granted) &
             static_cast<std::uint8_t>(requested)) == static_cast<std::uint8_t>(requested));
}

// ---------------------------------------------------------------------------
// Role descriptor
// ---------------------------------------------------------------------------

struct Role {
    std::uint8_t roleId   { 0U };
    char         name[24] {};
};

// ---------------------------------------------------------------------------
// Policy entry
// ---------------------------------------------------------------------------

struct PolicyEntry {
    std::uint32_t principalId { kInvalidPrincipal };
    std::uint16_t serviceId   { kInvalidServiceId };
    std::uint16_t methodId    { 0xFFFFU };
    std::uint8_t  roleId      { 0U };
    AccessAction  allowed     { AccessAction::kNone };
};

// ---------------------------------------------------------------------------
// Audit log entry (supports the forensic capability of UN R155 para. 7.3.7)
// ---------------------------------------------------------------------------

enum class AuditResult : std::uint8_t {
    kGranted = 0U,
    kDenied  = 1U
};

struct AuditEntry {
    std::uint32_t  principalId { 0U };
    std::uint16_t  serviceId   { 0U };
    std::uint16_t  methodId    { 0U };
    AccessAction   requested   { AccessAction::kNone };
    AuditResult    result      { AuditResult::kDenied };
    std::uint64_t  timestampNs { 0U };
};

// ---------------------------------------------------------------------------
// IamSecurityController
// ---------------------------------------------------------------------------

class IamSecurityController final {
public:
    IamSecurityController() noexcept;
    ~IamSecurityController() noexcept = default;

    IamSecurityController(IamSecurityController const&)            = delete;
    IamSecurityController& operator=(IamSecurityController const&) = delete;
    IamSecurityController(IamSecurityController&&)                 = delete;
    IamSecurityController& operator=(IamSecurityController&&)      = delete;

    // Init(), roles and policies: before the threads start.
    VoidResult Init() noexcept;
    VoidResult RegisterRole(Role const& role) noexcept;
    VoidResult AddPolicy(PolicyEntry const& entry) noexcept;

    /**
     * @brief  Decide on a call and write the decision to the audit log. One thread
     *         calls this, the network receive thread.
     * @return Ok only if a policy allows every requested action, otherwise
     *         Err(kUnauthorized).
     */
    VoidResult Authorise(std::uint32_t principalId,
                         std::uint16_t serviceId,
                         std::uint16_t methodId,
                         AccessAction  action) noexcept;

    /**
     * @brief  Move up to bufferSize entries, the oldest first, from the audit log to
     *         buffer. One thread calls this, also while another one runs Authorise().
     * @return Number of entries.
     */
    std::uint8_t DrainAuditLog(AuditEntry*  buffer,
                                std::uint8_t bufferSize) noexcept;

    /**
     * @brief  Number of audit entries that were not stored because the log was
     *         full. The oldest entries are kept: a flood of requests cannot
     *         remove the traces of its beginning. Can be called from any thread.
     */
    std::uint32_t LostAuditEntries() const noexcept;

private:
    void AppendAuditEntry(std::uint32_t principalId,
                          std::uint16_t serviceId,
                          std::uint16_t methodId,
                          AccessAction  action,
                          AuditResult   result) noexcept;
    static std::uint64_t GetMonotonicNs() noexcept;

    std::array<Role,         kMaxRoles>          roles_{};
    std::array<PolicyEntry,  kMaxPolicies>        policies_{};
    std::array<AuditEntry,   kMaxAuditLogEntries> auditLog_{};

    std::uint8_t              roleCount_    { 0U };
    std::uint8_t              policyCount_  { 0U };
    std::atomic<std::uint8_t> auditHead_    { 0U };
    std::atomic<std::uint8_t> auditTail_    { 0U };
    std::atomic<std::uint32_t> auditLost_   { 0U };
    std::atomic<bool>         initialised_  { false };
};

} // namespace soa
} // namespace norxs

#endif // NORXS_SOA_IAMSECURITYCONTROLLER_HPP
