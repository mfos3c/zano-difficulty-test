// Copyright (c) 2025 Zano Project
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once
#include "chaingen.h"

/**
 * @brief Test demonstrating the difficulty misalignment vulnerability
 * 
 * Vulnerability: In next_difficulty_1/2(), timestamps are sorted without sorting
 * cumulative_difficulties, causing misalignment between timestamps and their 
 * corresponding difficulty values.
 * 
 * Impact: An attacker can manipulate difficulty by setting future timestamps,
 * causing artificial PoW difficulty reduction.
 */
struct difficulty_misalignment_test : public test_chain_unit_base
{
  difficulty_misalignment_test();

  bool check_block_verification_context(const currency::block_verification_context& bvc, size_t event_idx, const currency::block& /*blk*/)
  {
    return true;
  }

  bool generate(std::vector<test_event_entry>& events) const;
  
  // Callbacks
  bool configure_core(currency::core& c, size_t ev_index, const std::vector<test_event_entry>& events);
  bool check_difficulty_drop(currency::core& c, size_t ev_index, const std::vector<test_event_entry>& events);
  bool record_baseline_difficulty(currency::core& c, size_t ev_index, const std::vector<test_event_entry>& events);
  bool verify_difficulty_manipulation(currency::core& c, size_t ev_index, const std::vector<test_event_entry>& events);

private:
  mutable currency::wide_difficulty_type m_baseline_difficulty;
  mutable currency::wide_difficulty_type m_manipulated_difficulty;
  mutable uint64_t m_baseline_height;
  mutable uint64_t m_manipulated_height;
};

/**
 * @brief Unit test for difficulty calculation functions
 * 
 * Directly tests next_difficulty_1() with misaligned timestamps and 
 * cumulative_difficulties to demonstrate the vulnerability.
 */
struct difficulty_misalignment_unit_test : public test_chain_unit_base
{
  difficulty_misalignment_unit_test();

  bool generate(std::vector<test_event_entry>& events) const;
  
  bool run_test_logic(currency::core& c, size_t ev_index, const std::vector<test_event_entry>& events);
};
