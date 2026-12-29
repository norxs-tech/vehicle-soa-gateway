// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        fault_injection.hpp
 * @brief       Access of the tests to private members, for faults that no caller can cause:
 *              a damaged pointer in a table, a counter at its limit. The production code
 *              stays as it is.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, ISO 26262-6 (fault injection test)
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_SOA_FAULT_INJECTION_HPP
#define NORXS_SOA_FAULT_INJECTION_HPP

/// The arguments of an explicit instantiation are exempt from access control (C++14,
/// [temp.explicit] 14.7.2/12). Used in the global namespace, as follows:
///
///     struct Count { using Type = int Counter::*; friend Type MemberOf(Count) noexcept; };
///     template struct ExposeMember<Count, &Counter::count_>;
///     ...
///     counter.*MemberOf(Count{}) = 7;
template <typename Tag, typename Tag::Type member>
struct ExposeMember {
    friend typename Tag::Type MemberOf(Tag) noexcept { return member; }
};

#endif // NORXS_SOA_FAULT_INJECTION_HPP
