# Tests

All tests are deterministic. They use generated regtest chains and scripted fake explorers (`src/demo/fakes.rs`, shared with the demo through `tests/common/mod.rs`), with no external network, a hand-set clock, and tokio's paused time where waits matter. Run them with `cargo test --locked`.

Broadcast resend fixtures cover both HTTP 404 and an unconfirmed status for an unknown transaction. Fake explorers default to the latter, matching Blockstream electrs.

Two examples are not tests:
- `examples/liar.rs` (`cargo run --example liar`) prints the five demo scenes from `src/demo/`. The browser version in `docs/` animates the same scenes from a WebAssembly build (`docs/build.sh`). Both refuse to say "caught" unless the code really caught it, and `demo.rs` below checks all five.
- `examples/socks_probe.rs` checks the SOCKS path to a real onion through your Tor.

Run the wallet setup checks separately from Cargo.

- `scripts/check-compose-zeus.sh --self-test` renders stock, Zeus and stacked BlueWallet configurations with named volumes and with the wallet override example. It checks the signet LND commands, cookie, Tor fragments, pinned images, private mounts, database and hub networks, and the hub's loopback port. For both storage layouts it also renders Electrum alone and stacked with Zeus and BlueWallet, checking the listener, fixed IP, LAN port, two network attachments, disabled outbound NAT and Tor forwarding target. It uses dummy wallet paths and reports a skip if Docker Compose is unavailable. Actual host port forwarding requires a live test.
- `scripts/electrum-onion.sh --self-test` uses fake Docker to check the hostname file requested, the printed onion and port, and failure on an empty, malformed or unreadable hostname. It needs no running stack.
- `scripts/zeus-qr.sh --self-test` checks binary-to-base64url encoding, valid and invalid hostnames and tokens, the pairing URI, failed and empty reads, and refusal when stdout is redirected. All inputs are synthetic. It requires neither Docker nor the QR package.
- `scripts/bluewallet-setup.sh --self-test` uses jq and a disposable private directory. Fake Docker, curl and QR commands exercise argument handling, file permissions, secret generation, terminal and overwrite refusals, certificate names, signet and port checks, account recovery, exact QR input for both devices, and invoice output. It needs no Docker daemon, network or wallet.
- `scripts/signet-watch.sh --self-test` runs the signet recorder against two made-up nodes on this machine with a hand-set clock (41 cases, about 10 seconds). It must catch a wrong hash, a missing block, other bytes under the same hash, a fork only Trust Issues showed, a reorg during the comparison, and a node that says it's synced on an old block. Unanswered, malformed and endless answers, a machine that slept and a full disk must each become a gap that is never filled in. It also checks the tip delays, the report after Ctrl-C, that the files are private and hold no login, and that a mainnet node, an outside address or a folder inside a repository is refused. It needs only uv.

## demo.rs: the liar demo (3)
| Test | Checks |
|---|---|
| the_demo_catches_all_five_lies | Five scenes, five catches, nothing missed |
| the_demo_ends_not_synced_with_a_critical_tip_alarm | The last scene drops "synced" and raises the critical tip alarm |
| the_demo_events_serialize_for_the_browser | The events become the JSON the web page reads |

## service.rs: running as a service (10)
| Test | Checks |
|---|---|
| health_needs_no_login_and_says_only_up_and_synced | `/health` answers without a login with only up/ready/synced; `/status` still needs it; a source down 5+ minutes drops "synced" |
| a_source_that_only_answers_a_refused_status_still_counts_as_reachable | After five minutes and one second, a 204 or 400 from one explorer keeps the node synced. An invalid answer lets that explorer's last success expire. |
| progress_resets_on_every_poll_even_when_every_source_fails | The watchdog's progress clock resets every poll, even with every explorer down (down isn't hung) |
| the_watchdog_pings_only_while_the_node_makes_progress | No ping once progress is older than one poll interval plus 180 s |
| watchdog_settings_are_read_like_systemd_means_them | `WATCHDOG_USEC` halved; `WATCHDOG_PID` must be ours; bad values mean no watchdog |
| notify_sends_one_datagram_to_the_socket | One datagram to the socket; abstract `@` sockets refused |
| systemd_hears_ready_only_once_the_checkpoint_is_agreed | No `READY=1` before the checkpoint is agreed. While starting and making progress, asks systemd for 90 s more every 30 s; stops asking once progress is older than the stall limit; the wait ends at the next check after the node is ready |
| a_start_that_never_agrees_stops_holding_up_boot | With every explorer failing (each failed poll still counts as progress), six hours of polls a minute apart: the wait gives up at 30 minutes and no more start-up time is asked for after that, so boot isn't held up forever |
| a_shutdown_during_a_slow_start_stops_the_ready_wait | A shutdown requested while the sources are still agreeing a checkpoint ends the start-up wait at once: it returns "not ready" and asks systemd for no more start-up time after that, while polls keep running for two more minutes (paused clock) |
| the_readme_says_when_systemd_hears_ready | The README's systemd paragraph says ready waits for the checkpoint and gives up after 30 minutes (`START_CEILING_SECS`), not that it comes when the port opens |

## chain_rules.rs: the header chain (99)
| Test | Checks |
|---|---|
| valid_chain_extends_from_checkpoint | A valid run of headers extends the chain; heights, confirmations, next block |
| checkpoint_above_genesis_hides_older_heights_except_genesis | Below the checkpoint only genesis is answerable |
| rejects_header_failing_proof_of_work | A header missing its target is refused, and nothing from that batch is kept |
| rejects_target_easier_than_the_network_allows | A target above the network's limit is refused |
| rejects_difficulty_change_where_none_is_allowed | `bits` may only change at a retarget boundary (and never on regtest) |
| rejects_header_more_than_two_hours_in_the_future | Bitcoin's 2-hour future rule |
| rejects_unknown_parent_and_broken_links | Headers must connect to what we know and to each other |
| switches_to_a_fork_with_more_work_and_reports_reorg_depth | The most-work branch wins; reorg depth is reported |
| ignores_a_fork_with_less_work | A lower-work branch is kept aside, not followed |
| rejects_header_not_later_than_the_median_of_the_last_eleven | A header's time must be later than the median of the 11 before it, inside one batch too |
| the_median_time_rule_waits_for_eleven_known_headers_above_a_checkpoint | Skipped until 11 earlier headers are known (fewer could refuse an honest header); applies after |
| at_a_retarget_the_bits_must_be_exactly_what_core_computes | With a 4-block test interval: at a retarget only Core's exact `bits` pass (one unit harder or easier, or unchanged, is refused); between retargets nothing may change |
| an_honest_four_times_harder_retarget_survives_compact_rounding | A 4x-harder retarget that rounds just under a strict quarter is accepted, with the period known and from a checkpoint inside it (the headers below it walked back by hash); one unit harder is refused |
| the_retarget_matches_real_signet_and_cores_rounding | Real signet block 330624 (0x1d14cd85 to 0x1d14fcee) computed exactly; 0x1d14fcee to 0x1d053f3b; time running backwards; the cap at signet's limit |
| a_retarget_just_above_a_checkpoint_needs_the_periods_first_header | From a checkpoint inside a period, no retarget passes until the walk back reaches the period's first header (one unit harder passed Core's permitted range on 5f78d99); the walk takes only the header with the hash it asked for, not one from another height or with other bits; part of the way isn't enough; then a wrong retarget is a provable lie and only the exact bits pass |
| bits_that_overflow_or_go_negative_are_refused_like_core | Core's `SetCompact` rules (negative, zero, overflow) on a table of `bits`; an overflowing 0x3f3fffff that wraps to the expected target is refused at a retarget (5f78d99 took it) |
| the_real_retarget_at_330624_is_exact_from_a_checkpoint_inside_its_period | Real headers 330623 to 330624: waits for 328608, then walks back through the 2015 real headers below 330623, each proven by hash (only those kept; nothing below 328608 answered); then 0x1d14fced is a difficulty violation, 0x3d14fcee is refused and the real header is followed |
| a_checkpoint_just_below_the_first_retarget_needs_no_vote_on_genesis | Regtest with a 16-block retarget: checkpoint at 15, one of two explorers down: the walk proves 14 to 1 from the other and takes genesis from what we know, and 16 to 20 are followed (d2097ae asked two explorers to vote on genesis and stopped at 15) |
| a_retarget_proceeds_while_the_deep_walk_is_still_in_progress | The tip crosses the held retarget at 160 while the walk for wallets continues at 64 headers per round. |
| an_honest_source_isnt_called_off_our_chain_while_our_retarget_hold_lasts | Same rules, checkpoint at 20 and the walk to 16 stuck (header 19 missing): held at 31 while the explorers move on to 34 for 32 minutes, and neither is flagged lagging (4d7ea63 flagged both as off our chain) |
| catching_up_more_than_2016_blocks_after_explorers_come_back | Paused time, same rules: both explorers down for a round, then back 2085 blocks ahead: the walk finishes and the chain is followed in steps of 2016 to 2100, nobody blamed (d2097ae never got past 15) |
| the_walk_back_is_bounded_by_what_the_rules_need | Real headers: from the last block of a period 2015 are walked by default, from inside one back to its first, from a period's first only the 10 the median-time rule needs; regtest walks nothing |
| a_linked_walk_header_still_needs_valid_pow | A child names a parent with invalid proof of work. The walk rejects it and the hash index stays empty. |
| a_deeper_floor_keeps_proven_headers_and_the_required_stop | Consensus is ready at 16. The walk reaches 5, rejects a wrong parent and retains all proven headers after the floor is raised. |
| catching_up_more_than_one_walk_works_across_a_fork_below_our_tip | Our tip on a branch forked 0, 1 or 10 blocks below it, explorers back 2017 blocks ahead on the other: the catch-up step starts 144 short of a full walk, so it connects and the tip reaches theirs, nobody blamed (c8b7481 stalled for good at a fork one block deep) |
| catching_up_across_a_fork_deeper_than_the_first_probe | Forks 145, 300 and 1000 blocks deep reach the honest tip within three rounds, including a tip below the old step height |
| a_shallow_fork_costs_one_extra_height_lookup | A fork 10 blocks deep costs 6 tip headers, 1882 step headers, two block hash lookups and one tip height request |
| a_fork_below_our_checkpoint_backs_off_across_tip_changes | A fork below checkpoint 800 gives a diagnostic without blame. A changed tip on the next poll costs six headers and no further probes |
| nearby_tips_cost_only_the_missing_headers | At height 5000, one, two or six new blocks, a sibling, and a sibling with a child each cost exactly their missing headers and no height requests |
| a_deep_fork_advances_from_the_headers_kept_on_a_side_branch | From height 5000 with common ancestors at 2984 and 2000, the first step stays on a side branch and the node reaches the honest tip at 7017 within four rounds |
| a_taller_side_branch_can_catch_up_across_a_difficulty_change | A retarget gives the branch at 6000 more work than its rival at 7872. The next poll advances past that stored header and switches to the winning tip at 8000 |
| a_shorter_branch_with_more_work_wins_after_more_than_one_walk | Two explorers switch from height 4000 to a harder branch at 2200, more than one walk from the fork. The node verifies the new branch, switches to it, and reports synced |
| rotating_short_tips_cannot_repeat_a_failed_deep_walk_during_backoff | A missing ancestor stops the deep walk. Two changes of the lower tip cost six headers each and no height probes. The full walk retries at 600 seconds |
| a_poll_skips_at_most_eight_stored_steps_and_resumes_next_poll | A short, high-work chain stays ahead while the node builds a competing branch to 24000. Each poll starts at the last matched height and looks up at most two more heights in increasing order |
| a_tip_height_one_block_behind_still_allows_a_full_step | A height one block behind the advertised hash at the 2016-header boundary still lets the node reach the tip in two rounds |
| an_exhausted_walk_retries_the_same_tip_after_ten_minutes | A lagging height costs one full walk and the overlapping step is unavailable. After the height catches up, the unchanged tip gets six header requests at 599 seconds and a full retry at 600 |
| another_source_can_supply_the_missing_ancestry_during_backoff | A second explorer supplies all but one or seven headers. The first explorer's unchanged tip connects on the next poll |
| rotating_unreachable_tips_share_one_backoff_per_source | Across 191 minute-by-minute polls, rotating three unreachable tips and genesis buys one full walk per wait of 10, 20, 40 or 60 minutes |
| a_short_walk_that_adds_to_a_side_branch_clears_the_sources_backoff | A short walk proves a side-branch header during backoff. The same explorer can immediately take another full step even though our best tip stayed put |
| seven_new_headers_connect_even_when_the_height_endpoint_fails | After a tip-height transport error, the walk keeps the six headers already fetched and the seventh connects in the same poll |
| a_missing_height_endpoint_allows_multi_step_catch_up | With tip height always returning 404 and the other explorer down, the node reaches 1872 from genesis in one poll and 2017 in the next |
| seven_new_headers_connect_when_the_first_anchor_probe_returns_503 | With one explorer down and the other's first probe at 4856 returning 503, seven header requests take the node from 5000 to 5007 in one poll |
| a_broken_anchor_probe_still_allows_multi_step_catch_up | A persistent 503 at height 4856 leaves one working route from 5000 to 7017. The node walks 2016 headers from the tip, steps to 6872 in the same poll, and reaches 7017 in the next |
| a_broken_step_lookup_still_allows_a_walk_from_the_tip | With genesis stored and the lookup at 2011 always returning 503, all 2011 headers connect by hash in one poll |
| a_permanently_stale_height_still_allows_multi_step_catch_up | The explorer advertises the hash at 2017 and a height of 2010 throughout. The node reaches 1872 in the first poll and 2017 in the second |
| a_stale_checkpoint_hash_still_allows_the_tip_walk_to_connect | The explorer still names an old hash at our checkpoint height but serves all seven headers to its tip 5007: they connect in that poll (the fork diagnostic waits for the tip walk to fail) |
| a_transient_fallback_error_retries_after_the_source_cooldown | A 503 on the fallback step lookup, or a rate limit during its walk, starts no catch-up backoff: the unchanged tip is retried once the source's own cooldown ends |
| a_missing_header_can_be_retried_when_the_fallback_step_exists | Tip-height 404 and one archive miss deep in the walk: 2016 + 1872 header requests in the first poll, then once the header is back the node reaches 1872 and then the tip |
| seven_new_headers_connect_when_the_first_anchor_probe_returns_404 | A 404 at the first probe, above or at the checkpoint, costs one height lookup. Seven header requests connect the tip in that poll |
| a_long_discovery_cooldown_resumes_without_repeating_the_failed_request | A 60-second rate limit on the probe or tip height ends the poll promptly. Each cooldown is followed by a tip walk, with an overlapping step if the walk runs out |
| a_missing_header_late_in_a_step_backs_off_the_long_walk | Header 1 is missing after a walk from 2016. The next poll requests only six headers at 599 seconds. Once the header is available, the node retries at 600 seconds and reaches 2017 |
| a_restored_node_counts_a_source_only_after_reaching_its_tip | After a restart, a verified step from one explorer and a known tip from another leave the node unsynced until the first tip connects |
| reaching_the_advertised_tip_in_one_step_clears_the_branch_warning | A restored node steps from 20 to 2036 while the advertised hash is at 2036 or 2035. Both cases report synced and clear the explorer's branch warning in that poll |
| a_transport_error_partway_through_a_step_allows_the_same_tip_to_be_retried | After six tip headers and two probes, the third header from the selected step fails. The unchanged tip connects on the next poll after the transport cooldown |
| an_explorer_behind_the_first_probe_can_still_connect_its_tip | An explorer whose chain ends below the first probe can still supply its side branch by hash |
| a_slow_explorer_doesnt_hold_up_the_round_and_the_walk_prefers_the_fast_one | Paused time: one explorer takes 89 s per header: every round ends within the 20 s walk limit plus a second, the walk finishes from the fast one, and the slow one is asked at most twice (c8b7481 held a round for minutes) |
| an_explorer_without_the_old_headers_is_asked_for_them_less_and_less | Paused time: two explorers answer "not found" for every walk header: over 30 rounds a minute apart each is asked at most 10 times, nobody blamed (c8b7481: 30 each) |
| an_old_block_vote_is_checked_against_headers_walked_while_it_waited | Paused time: two explorers slowly name another block at 15 while a round walks back past it: the proven block is answered and both are marked bad (c8b7481 took the vote) |
| the_walk_finishes_even_when_every_explorer_is_slower_than_a_round | Paused time: two explorers take 21 s per old header: the round limit doubles after a round that proves nothing (at most 120 s), and the walk finishes (95a01d5 never did) |
| many_lookups_of_the_checkpoints_parent_fetch_its_header_once | Paused time: 100 lookups at once of the checkpoint's parent, 1 s explorers: one header fetch (95a01d5: 100) |
| a_hung_old_block_vote_stops_at_the_deadline | One explorer answers and one stalls for ten minutes. The wallet gets a retryable error after 45 seconds. |
| an_unsent_lookup_leaves_the_next_token_for_the_tip | At 0.01 requests/s, tip polls queue before and after the cutoff. The first reaches the source at 100 s and the second waits for another token. A lookup already sent stays charged. |
| a_queued_broadcast_keeps_its_turn_during_old_block_lookups | With one token per second, the fake explorer receives the actual broadcast in the second slot while old-block lookups keep arriving. |
| cancelling_a_reservation_cannot_double_book_a_later_slot | A broadcast is canceled with another already queued. The next two transactions reach the fake explorer in their own slots, one second apart. |
| a_broadcast_sees_cooling_even_with_tip_polls_queued | Both explorers return a ten-minute retry time while tip polls wait for tokens. A broadcast reports cooldown immediately. |
| an_impossible_vote_is_blamed_before_its_peer_times_out | A names genesis at height 5 and is marked bad while B's vote is still pending. |
| the_deadline_checks_completed_votes_against_the_walk | A votes before the walk proves height 15. At cutoff the wallet gets the proven hash, A is marked bad, and the stalled B stays usable. |
| a_slow_old_block_voter_still_serves_tips_and_broadcasts | After a vote times out, the other two sources answer the next old-block lookup. The slow voter still answers its tip poll and receives the transaction. |
| a_conflict_at_cutoff_warns_and_only_a_long_outstanding_vote_backs_off | Two voters disagree and the third stalls. The warning appears at cutoff and clears on agreement. A vote outstanding for 20 seconds loses priority on the next lookup. One outstanding for 19 seconds keeps its turn. |
| proof_during_the_first_disagreement_spares_the_third_source | The walk settles the first two votes. The source on our chain is marked bad, the one on a fork gets a warning, and the third receives no vote request. |
| a_header_ready_at_the_old_block_deadline_is_accepted | The original first voter is asked for the header even though its vote arrived second. Its header arrives at exactly 45 s and wins the timer tie. |
| a_vote_at_the_cutoff_cannot_start_a_header_request | The second agreeing vote arrives at exactly 45 seconds. Neither explorer receives a new header request. |
| a_queued_old_block_lookup_has_its_own_deadline | A second lookup starts five seconds later and gets 45 seconds in total, including its time in the queue. |
| the_old_block_retry_uses_the_time_left_after_the_first_vote | The first vote and its backoff leave ten seconds for the retry. |
| a_cut_off_header_fetch_leaves_the_next_lookup_a_fresh_vote | A header fetch stalls after two sources agree. The cache stays empty. A fresh vote succeeds after backoff. |
| a_source_that_served_a_wrong_header_stays_bad_after_the_deadline | The first voter sends block 4's header for block 5. Its status shows it is bad while the second fetch is pending and after the deadline. The slow voter stays usable. |
| a_proven_old_hash_answers_even_if_its_header_hangs | The hash RPC returns the checkpoint's proven parent at 45 s. Two concurrent header RPCs share one fresh download, verify the returned bytes, and a later call uses the cache. |
| a_proven_header_rpc_has_its_own_deadline | A header RPC for the proven parent stops at 45 s. An unproven, uncached hash makes no explorer request. |
| a_proven_header_that_no_source_serves_is_retryable | The proven parent returns the retryable header error both when every source refuses and when all are already cooling. |
| getblockhash_then_getblock_serves_the_proven_parent | After the hash RPC times out fetching the parent header, the raw block RPC rejects a tampered body and serves the verified copy. A verbose call finds its height and header without another download. |
| old_getblock_tries_a_second_source_while_the_first_is_silent | After a hash lookup, the first explorer takes 60 seconds to send the block. The second supplies the verified bytes at 15 seconds. |
| old_getblock_gives_a_sending_source_time_to_finish | The first byte arrives at 10 seconds and the verified block at 30 seconds. Only one explorer receives a request. |
| old_getblock_skips_a_third_source_when_either_download_is_sending | A sends from 20 to 35 seconds. B stays silent or returns a bad copy at 22 seconds. C gets zero requests in both cases. |
| old_getblock_tries_a_second_source_when_the_body_stalls | The first byte arrives at 1 second but the rest takes 600 seconds. A second source supplies a verified block at 30 seconds. |
| old_getblock_waiters_share_progress_and_return_together | The second caller fetches the backup while the first is waiting on a silent source. Both return the verified bytes at 32 seconds and the third explorer gets zero requests. |
| old_getblock_times_out_without_caching_or_blaming_a_source | Three stalled downloads give a retryable error at 45 seconds. The slots are released, every source stays usable, and the retry fetches a fresh copy from the source that waited only 15 seconds. |
| old_getblock_rejects_a_bad_fast_copy_while_the_honest_copy_arrives | The fast explorer serves a tampered block and is marked bad. The honest download finishes at 35 seconds and supplies the bytes for this call and the next. |
| old_getblock_includes_waiting_for_a_download_slot_in_its_deadline | Two checkpoint downloads hold the source's slots. The old-block RPC times out at 45 seconds without sending a request. |
| an_explorer_on_another_branch_isnt_banned_for_naming_its_own_block | Paused time: an explorer whose chain forks below our checkpoint names its own block at 15 while the walk proves ours: warned (`old-block-other-branch`), not marked bad (95a01d5 banned it) |
| the_last_proof_check_sees_every_vote_and_answers_when_voters_cant | Paused time: a minority vote for another block at 15 is blamed when the walk proves 15 during the header fetch, and the proven block is answered although its voters can't serve the header (95a01d5: unblamed, then an error) |
| an_explorer_that_errors_on_walk_headers_backs_off_like_one_that_misses | Paused time: one explorer answers 403 after 50 s, the other serves headers in 85 s: the failing one backs off and the walk finishes (65d91d8 stalled) |
| an_impossible_old_block_vote_is_blamed_whatever_the_explorers_tip | Paused time: an explorer whose tip we never learn names genesis at 15: marked bad, not excused as another branch (65d91d8 warned) |
| a_slow_lookup_for_another_height_doesnt_hold_up_a_proven_answer | Paused time: a 70 s vote for height 5 doesn't hold up the checkpoint's parent, answered in under 10 s (65d91d8: 70 s) |
| a_failing_walk_source_stays_behind_even_when_polls_are_far_apart | Paused time, 15 minutes between polls: an explorer failing with 403 after 35 s stays behind one serving headers in 88 s, and the walk finishes (a51f0db stalled) |
| impossible_votes_at_an_unproven_height_are_blamed_and_never_win | Genesis named at height 5 (never walked) is blamed; two votes for walked block 12 at height 4 are blamed and don't win (a51f0db returned block 12) |
| an_answer_the_walk_later_disproves_is_never_served_again | Two explorers name block 12 at height 4 before the walk: it wins then, but once the walk proves 12 it's never served again, and votes for the proven parent of the lowest walked header (9) at 3 don't win; both voters are marked bad (966020f served the cached answer) |
| a_queued_lookup_is_answered_as_soon_as_its_height_is_proven | Paused time: a lookup queued behind a 70 s vote for another height is answered within 10 s once the walk proves its height (a51f0db: 70 s) |
| the_median_time_rule_uses_the_headers_walked_below_the_checkpoint | A header at the median time of the 11 ending at the checkpoint passes while only the checkpoint is known and is refused once the 10 below are walked; the reported median time counts them too (c8b7481 didn't) |
| the_median_time_at_a_real_checkpoint_counts_the_walked_headers | Real 330623 with its period walked: median time 1794546305, as getblockheader and getblockchaininfo report it (c8b7481 gave 330623's own time) |

## signet_signatures.rs: signet block signatures, BIP325 (35)
Real standard-signet blocks in `tests/fixtures/` (read once from a local node: 330624, 331301, 331313, 331314, 331280 to 331282, and the headers 328608, 330623, 331279, 331300, 331312 and 331313; every header 328608 to 330623, read from an explorer and checked by hash and link), plus a header ground on top of the `OP_NOP` block, and two altered copies of block 331314 with their proof of work ground again: one with a signature bit flipped, one with `OP_NOP` in front of its solution.

| Test | Checks |
|---|---|
| real_signet_blocks_carry_valid_signatures | Blocks 331314 and 331301 pass, and fail with one signature bit changed; genesis needs no signature |
| a_flipped_bit_in_the_signature_or_the_signed_header_fails | A flipped signature bit, a changed time or reordered transactions all fail |
| a_missing_or_moved_solution_fails | No solution, one in another output or an earlier commitment, a bare header, leftover bytes, no commitment: all refused; a moved solution isn't even found (`find_solution`), the real one is |
| the_solution_is_judged_like_bitcoin_cores_interpreter | Equivalent scriptSigs pass, and fail with a signature bit flipped; a non-empty dummy, missing dummy, loose DER (including a padded signature the lenient parser reads as the real one), empty signature, other sighash byte or a witness fail; non-push opcodes are refused by name |
| only_the_standard_signet_challenge_is_accepted | Any other challenge (OP_TRUE, swapped keys) is refused, saying why |
| the_forged_fixture_is_the_real_block_with_one_bit_flipped | The forged fixture differs by one bit, inside the signature's DER body, commits to it honestly and meets the real target |
| a_valid_pow_header_without_a_valid_signature_marks_its_source_bad | Fake explorers on signet: the forger is marked bad, the real block is followed and sampled, and status and `getblock` cost no extra requests |
| regtest_blocks_need_no_signature | Regtest skips the check and its chains run as before |
| malleated_copies_of_a_real_block_are_refused | 331314 with its witnesses stripped or its last transaction repeated keeps its header and signature but is refused; so are a missing or short reserved value, a changed witness, and witness data with no commitment; the real block and a witness-free block without a commitment pass |
| a_malleated_body_never_reaches_the_cache_and_the_honest_copy_is_served | Fake explorers: the malleator is marked bad, the real body is followed and served, and an honest explorer answering later isn't blamed |
| a_solution_we_dont_model_is_refused_without_blaming_anyone | The `OP_NOP` block isn't followed or served (tip and `getblock` of an old block), nobody is marked bad, a warning says why, and it isn't downloaded again |
| the_nop_fixture_is_the_real_block_with_one_opcode_added | The `OP_NOP` fixture differs from 331314 only by that opcode, commits to it honestly and meets the real target |
| bootstrap_refuses_a_checkpoint_from_another_signet | Two explorers agreeing on a starting block that isn't signed for our signet: no start; with the real block it starts |
| bootstrap_checks_the_height_proof_of_work_and_genesis | The automatic start refuses block 331314 offered at height 1 (BIP34), a signed copy missing its target, and genesis at height 1; old-block lookups refuse genesis above height 0 (all taken on 5f78d99) |
| a_retarget_above_the_checkpoint_waits_for_the_periods_first_header_without_blame | Real 330623 to 330624: while the explorers can't serve the headers below the checkpoint the retarget waits, with a warning and no blame; once they do, the walk back proves them down to 328608 and the retarget is checked exactly and followed (5f78d99 followed it at once); paused time, as a "not found" earns a 5 s wait before an explorer is asked again |
| the_first_transaction_must_be_the_only_coinbase | A regtest block whose first transaction spends an ordinary output but carries a matching witness commitment, or one with two coinbases, is refused (5f78d99 took the first) |
| the_unsupported_solution_warning_stays_until_that_block_is_superseded | Catching up past 331313 to the `OP_NOP` 331314: the warning stays (5f78d99 cleared it), also when refused again from the cache, and goes when the real 331314 wins |
| an_unreadable_signet_block_holds_the_tip_without_blame_until_superseded | Two competing blocks hold the tip at 331313. The unreadable body and unsupported signet solution each keep their own warning until the real 331314 wins. |
| a_stalled_download_doesnt_hold_up_a_ready_source | Paused time: one explorer stalls on the download, the other has the block followed within the 10 s wait plus a second, one download each (5f78d99 waited on the stalled one) |
| a_cancelled_download_leaves_no_slot_behind | Downloads given up by their callers, and a waiter giving up, leave no download slot behind (5f78d99 left two) |
| a_new_block_is_downloaded_once_however_many_sources_offer_it | Two explorers, a slow download: the block is fetched once |
| a_withheld_block_stops_the_run_there_without_blame | Three new headers, the third block withheld: two are followed, nobody is blamed, the tip moves once it's served |
| one_honest_explorer_is_enough_to_prove_the_periods_first_header | Real 330623 to 330624 with a single explorer: the walk back proves 328608 and the retarget is followed (d2097ae needed two explorers to vote) |
| an_explorer_lying_about_a_walked_header_is_caught_and_the_walk_goes_on | One explorer serves real headers from the wrong heights below the checkpoint: it's marked bad for a header that doesn't hash to what was asked, and the walk finishes from the honest one (d2097ae held the retarget) |
| two_explorers_agreeing_on_a_wrong_period_start_change_nothing | Both explorers name 330622 (valid proof of work, same bits) as block 328608: ignored, 330624 is followed, nobody blamed (d2097ae took the vote and held the honest chain for good) |
| a_wrong_bits_sibling_after_the_retarget_doesnt_reopen_the_hold | After the real 330624, an explorer offers a sibling one unit harder: refused as a difficulty violation, and no retarget warning comes back (d2097ae reopened it) |
| the_unsupported_solution_warning_counts_the_whole_competing_branch | The `OP_NOP` 331314 with a block on top: after the real 331314 wins, the warning stays, since the refused branch has more work (d2097ae cleared it) |
| many_waiting_callers_start_at_most_one_extra_download | Paused time: 20 `getblock` calls for one block from a 15 s explorer make at most 2 downloads (d2097ae made 20) |
| one_explorer_gets_at_most_two_block_downloads_at_once | Paused time: 20 different blocks from one slow explorer: 2 downloads at a time, all 20 served (d2097ae started 20 at once) |
| a_walk_round_fetches_at_most_64_headers | Real 330623 with one explorer: each round walks exactly 64 headers with 64 requests |
| a_height_the_walk_proved_is_never_put_to_a_vote | After the walk, two explorers naming 330622 at 328607 (named by 328608's header) and at 330000: the proven hashes are answered without asking, nobody blamed (c8b7481 took the vote at 328607) |
| two_stalled_downloads_dont_hold_up_a_third_ready_source | Paused time, three explorers, two stalled on the download: the ready one has the block followed within the 10 s wait plus a second, at most 3 downloads (c8b7481 waited behind both) |
| many_callers_across_many_explorers_make_at_most_three_downloads_of_a_block | Paused time: 20 `getblock` calls for one block across 5 slow explorers (whose own limits would allow 10) make at most 3 downloads |
| a_non_push_solution_without_any_valid_signature_is_a_provable_lie | A solution with a non-push opcode (`OP_NOP`, `OP_NOP OP_DUP`, `OP_0 OP_DROP`) and no valid signature anywhere, none at all, or a push cut short is a provable lie (6d5393f called it unsupported and blamed nobody); with the real signature it is still refused without blame
| a_forged_signet_header_ahead_of_our_clock_is_still_blamed | A lone explorer serving the forged 331314 ten minutes past the two-hour limit is marked bad for its signature (4d7ea63 held it back unchecked and never blamed it); the real 331314 as far ahead is downloaded once and blames nobody, with `clock-behind` up |

## proofs_fees_limits.rs: proofs, fees, politeness (15)
| Test | Checks |
|---|---|
| verified_block_must_match_hash_and_merkle_root | Refuses a wrong hash or edited transaction. Short junk, a block with the right header and an unknown segwit flag, and that transaction alone all give `Undecodable`. |
| verified_tx_must_match_txid_and_not_be_64_bytes | Checks the txid and refuses a 64-byte base size with or without a witness |
| merkle_branch_checks_every_position_and_rejects_tampering | Electrum-style proofs at every position; flipped bits and edited nodes fail |
| fee_pick_uses_the_nearest_target_that_is_not_slower | Choosing a source's estimate for a target |
| fees_use_median_normally_and_highest_when_urgent_and_are_clamped | Median, max for 6 blocks or sooner, floor and ceiling |
| one_source_cannot_set_the_fee_alone | With 3+ sources the top figure counts only up to 2× the next (the live 1,999 sat/vB outlier answers 1.93); with 2, the higher one (a low liar can't reach the floor); spikes, agreement, ceiling, four sources |
| fee_disagreement_is_more_than_double | The 2× alarm threshold |
| token_bucket_allows_a_burst_then_the_rate | Burst then rate; asking for more than 2/s is clamped |
| refunding_one_token_preserves_the_fraction_already_earned | Returning one token after a quarter of the interval keeps that credit and preserves the spacing of subsequent takes. |
| cancelling_all_queued_slots_restores_the_budget_in_any_order | Three slots are returned in different orders. At two requests per second, the next two callers still get the half-second and one-second slots. |
| backoff_doubles_from_five_seconds_to_a_ten_minute_cap | 5, 10, 20 … 600 s, plus jitter |
| the_coinbase_height_matches_cores_bip34_encoding | BIP34 as Core writes `CScript() << height`: 0 as OP_0, 1 to 16 as OP_1..OP_16 (a one-byte push of them refused), 128 and 255 with a 0x00 sign byte, 32768 and 8388608, the real 331314; trailing bytes allowed, non-minimal or wrong pushes refused |
| duplicated_merkle_nodes_only_prove_the_left_position | The last leaf in a three-transaction block proves position 2. Fabricated right children at leaf and interior levels and positions outside the tree fail |
| quotes_below_the_floor_alone_are_not_a_disagreement | Quotes are compared after the 1 sat/vB floor, as served: 0.25 against 1 and 0.1 against 2 aren't a disagreement; 0.25 against 3 and 0.5 against 2.5 still are |
| spare_tokens_preserve_the_reserve_and_never_book_future_slots | An idle one-token bucket at 0.25 req/s serves Electrum again after four seconds, and a bucket below 0.25 req/s never serves Electrum. In a two-token bucket, spare admissions preserve one ordinary token and leave tickets and refunds intact |

## fee_coverage.rs: fee coverage and warnings (16)

| Test | Checks |
|---|---|
| served_fees_never_depend_on_the_band | Served fees match the original aggregate across seven targets, four band settings and zero to four valid quotes, including invalid inputs and a quote of 1e300. |
| proposed_caps_every_target_and_source_count | The cap uses twice P75 through six blocks and P75 thereafter, with a minimum of 50 even without a band. Covers both quote orders, exactly 2× and just over, the lowest quote, the relay floor, the ceiling and proposals never exceeding served fees. |
| claimed_fee_observations_use_the_subsidy_and_full_weight | Both halving intervals (and mainnet/testnet without a panic), late shifts, multiple outputs including a witness commitment, money-range and overflow checks, fractional rates and an underclaim. |
| fee_band_requires_recent_positive_observations | Empty, missing, zero and positive samples, nearest-rank quartiles with an outlier, six-observation minimum, future timestamps and both age boundaries. |
| two_source_status_shows_the_proposal_while_rpc_serves_the_existing_fee | Authenticated status and fee RPC with a hand-set clock. At exactly 15 minutes the third quote counts. One second later two quotes serve 1,000 with a proposal of 50. Recovery clears the coverage warning. The two-source note stays out of getblockchaininfo `warnings`; the disagreement stays in. |
| status_shows_proposals_for_six_targets_while_rpc_serves_the_ceiling | Six proposals follow P75 from verified bodies and fall to 50 when the tip expires. Status and fee RPCs keep serving 1,000 sat/vB, and reading status leaves the ceiling warning alone. |
| the_ceiling_alarm_needs_two_quotes_at_the_ceiling_and_is_status_only | Two valid quotes at or above the ceiling trigger a status warning for the first urgent target. Its start time survives updates. A lower or stale quote clears it. Checks all three RPC warning fields and the fallback when only a 144-block quote exists. |
| agreement_at_the_configured_fee_ceiling_is_status_only | When both sources quote the configured ceiling of 12 sat/vB, the node serves and proposes 12 without disagreement. All three RPC warning fields are empty. The ceiling alarm clears when one source quotes 11.9. |
| fee_warning_text_is_rounded_to_one_decimal | Both alarms and the RPC disagreement warning show a proposal of 74.7 and P75 of 37.3, preserve 999999999999999.5, omit trailing zeros and stay under 400 characters even with a quote of 1e300. |
| status_keeps_fee_warnings_until_the_next_poll | Downloading verified bodies changes the displayed fee band. Status and RPC warnings keep their previous message until the next poll, which updates it and preserves its original since time. |
| a_verified_body_without_a_fee_summary_is_not_missing | A verified body with an out-of-range coinbase changes the count from missing to unsummarized and supplies no fee observation. |
| fee_sampling_has_the_same_request_budget_with_and_without_a_band | Positive and zero-claim chains match the original per-explorer call counts through poll, historical and repeated getblock, fee RPCs, status reads, a 429 and restore. Only twelve heights count. |
| only_verified_bodies_on_the_current_best_branch_contribute | A verified losing branch leaves the band intact. Tip expiry or a winning fork drops the proposal from 80 to 50, and the new branch contributes its previously cached bodies. |
| a_split_only_at_long_targets_raises_no_disagreement_alarm | Explorers agree for the next block and differ 9x at 144 blocks: no fee-disagreement alarm (urgent targets only, as before). |
| quotes_below_the_relay_floor_dont_raise_a_disagreement | One explorer quotes 0.25 sat/vB (Core's newer 0.1 relay minimum), two quote 1: the node serves 1 and raises no fee-disagreement alarm. |
| fee_disagreement_shows_quotes_after_the_relay_floor | With quotes of 0.04, 3 and 3 sat/vB, the disagreement warning shows a low of 1 and a high of 3 on /status and in getblockchaininfo. |

## config_rules.rs: safety rails (19)
| Test | Checks |
|---|---|
| only_signet_and_regtest_are_allowed | Mainnet, testnet and testnet4 are refused |
| onions_go_through_tor_and_clearnet_is_refused | Onions need Tor; public hosts and https are refused; local hosts go direct |
| default_signet_config_uses_three_independent_onions_through_tor | The defaults are three onions (mempool.space, Emzy, Blockstream), all via Tor |
| needs_two_sources_and_respects_the_request_ceiling | At least two sources; no more than 2 requests/s; unknown keys refused |
| checkpoint_parses_height_and_hash | `height:hash` format |
| two_sources_on_one_host_and_port_are_one_source_in_the_file_too | Two sources on the same host and port (any path, slash, case, default port, and every loopback spelling: localhost, 127.x.x.x, `[::1]`) are refused, from the file and from the list |
| syntax_errors_report_only_the_position | A broken config file is reported as line, column and "wrong type or syntax", never its text; a wrong type also names the key and expected type, never the value |
| the_unspecified_address_is_never_a_source | `0.0.0.0` and `[::]` are refused as sources |
| urls_that_cannot_be_shown_safely_are_not_shown | Single slash, no scheme, no host, percent-encoded `@`: the URL is never echoed, the source name is |
| tor_socks_must_be_host_and_port_with_no_login | `user:pw@host:port`, schemes and extra colons are refused without echo; plain hosts and `[::1]` work |
| source_urls_with_a_login_are_refused_and_never_echoed | `user:password@` in a source URL is refused and never shown in an error |
| numbers_in_the_file_must_be_finite_and_above_the_floor | `inf`, `nan` and a request rate under 0.01/s are refused |
| blank_string_overrides_are_refused_by_name | A blank override is an error naming the setting; `tor_socks` must be `host:port` |
| config_debug_omits_credentials | Both Debug formats omit the configured username and password. |
| rpc_user_cannot_contain_a_colon | Loading a username with a colon reports the field and delimiter without echoing the login. A colon in the password is accepted. |
| zmq_settings_accept_only_private_tcp_endpoints_and_default_off | Both topics default off, accept loopback and private IPv4/IPv6 endpoints, and reject public, wildcard and malformed endpoints. |
| a_blank_rpc_password_or_user_is_refused | A blank or whitespace-only `rpc_user` or `rpc_password` is refused by name, without echoing the other value; a password with spaces inside is kept as written |
| two_sources_with_one_name_are_refused | Two sources with one name (after trimming) are refused, from the file and from the list; different names load |
| an_onion_is_one_explorer_whatever_its_subdomain_or_port | `www.`, `a.b.`, another port or upper case in front of the same onion is the same explorer; two different onions are two |

## config_env.rs: settings from flags and environment variables (24)
| Test | Checks |
|---|---|
| environment_variables_alone_are_enough | No file needed: network, Tor, bind and data dir from the environment, default onion sources |
| flags_beat_environment_variables_which_beat_the_file | Precedence: flag, then environment variable, then file |
| electrum_is_opt_in_and_uses_flag_env_file_precedence | The real binary shows Electrum off by default, accepts file, environment and flag overrides in order, and rejects an invalid address |
| electrum_header_floor_defaults_only_for_a_signet_listener | Checks the default (316512, where Electrum desktop's signet checkpoints end) with the listener on and off for signet and regtest. |
| the_public_docs_give_the_same_electrum_header_floor | README.md and examples/signet.toml both name 316512 and no longer tell Electrum desktop users to set 0 (a walk back to genesis) or call 318528 the default. |
| electrum_header_floor_accepts_genesis_and_requires_a_block_height | The environment overrides the TOML height. Genesis is accepted, malformed and out-of-range heights are refused. |
| neither_a_flag_nor_an_environment_variable_can_pick_mainnet | Mainnet and testnets are refused from both routes |
| sources_from_the_environment_follow_the_same_rules | Clearnet, a single source and malformed entries (each next to two good ones) are refused; onion plus a home machine is routed correctly |
| the_network_must_be_set_somewhere | No network anywhere is an error ("network must be set") |
| passwords_never_come_from_flags_or_the_environment | `--rpc-user`/`--rpc-password` are clap's unexpected arguments, the env var is ignored, `rpc_auth` never names the user or shows the password |
| the_old_command_lines_still_work | `health-check --config F [--synced]` still works |
| health_check_synced_follows_what_the_server_says | Against a loopback `/health`: not synced means `--synced` exits 1, plain exits 0; synced means both exit 0 |
| the_bare_old_form_works_with_the_flag_on_either_side | `--config F check-config` and `check-config --config F` |
| a_repeated_config_flag_is_refused_and_a_dash_name_is_allowed | Two real `--config` flags (either form, either side of the subcommand) are refused; files named `-dash.toml` or `--config` work |
| syntax_errors_never_echo_the_file | An unterminated password, a cookie file and a wrong type never appear in the error |
| check_config_names_no_user_and_sources_carry_no_login | `rpc_auth` line without the user name; logins in source URLs refused; `--help` shows no environment values |
| numbers_must_be_finite_and_requests_must_reach_the_limiters_floor | `1e309`, `inf`, `nan`, rates under 0.01 or over 2 refused, with the setting named |
| a_blank_value_never_overrides_the_file_and_tor_must_be_host_and_port | Empty or blank values for every setting are errors; bad `tor_socks` refused; stray whitespace trimmed |
| only_the_winning_number_is_parsed | A bad environment number doesn't break a flag that beats it |
| spaces_inside_a_sources_entry_are_refused | Whitespace in a name or URL is an error, not folded into the URL |
| duplicate_sources_are_refused_from_flags_and_the_environment | The same host and port twice is refused; another port is fine |
| a_password_in_the_environment_is_ignored_loudly_and_never_echoed | Warning on stderr naming the variable, never its value |
| a_url_that_cannot_be_shown_safely_is_never_echoed | Malformed source URLs with a login (env and file) never appear in the output |
| a_tor_address_with_a_login_is_refused_and_never_printed | `tor_socks` with `user:pw@` is refused from env and file, never printed |

## adversarial.rs: lying, hiding and failing sources (72)
| Test | Checks |
|---|---|
| two_honest_sources_mean_synced_at_their_tip | Synced at the shared tip, with only the two-source fee coverage warning |
| one_reachable_source_is_never_enough_to_be_synced | One source: follows the chain, but not "synced", with an alarm |
| one_honest_source_beats_a_withholding_one_and_the_withholder_is_flagged | Most work beats a vote; a lagging source is flagged after 30 min and stops counting |
| when_every_source_hides_blocks_the_tip_alarm_fires_and_sync_is_dropped | Warning at 90 min, critical and not synced at 3 h |
| a_source_serving_a_header_without_proof_of_work_is_marked_bad | Liar ignored and alarmed; honest progress continues |
| a_header_that_does_not_hash_to_what_was_asked_is_a_lie | Substituted header means bad |
| a_lower_work_fork_is_ignored_without_blaming_the_source | Forks aren't lies |
| a_tampered_block_is_refused_and_fetched_from_another_source | Edited blocks are never served; the true copy comes from another source |
| a_source_on_another_network_is_never_used | Wrong genesis: alarm, never asked again |
| bootstrap_needs_two_sources_agreeing_six_blocks_down | Starts 6 below the agreed tip; refuses when sources disagree |
| unspent_needs_two_agreeing_sources_and_a_proven_confirmation | `gettxout` answers only with two votes and a merkle proof |
| old_funding_needs_a_walked_header_and_a_spend_wins | Below the checkpoint, `gettxout` returns null even after a height vote caches the header. Once the walk reaches it, the funding output has four confirmations and the block RPCs work without a height vote. A verified spend returns null. |
| a_proven_spend_beats_any_number_of_unspent_claims | One proven spend outweighs two liars |
| a_false_spent_claim_marks_the_liar_bad | A made-up spender is caught |
| an_unconfirmed_output_is_answered_as_null | Fail closed on unconfirmed funding |
| two_sources_serving_the_same_unreadable_transaction_blame_nobody_and_raise_the_alarm | Matching unreadable copies raise a warning without blame. It clears at the next block and returns on another refusal. |
| one_source_alone_serving_an_unreadable_transaction_is_not_banned | One unreadable copy and one miss give a warning. Later proof clears it without blame. |
| an_unreadable_transaction_beside_a_matching_copy_bans_nobody | A matching transaction is served in either source order without a ban or warning. |
| a_stripped_transaction_cannot_disprove_an_unreadable_witness | A stripped transaction matches the txid even when another source sends an unknown segwit flag. Neither source is banned. |
| getrawtransaction_fails_closed_while_the_unreadable_alarm_is_up | Two misses and one unreadable copy give “try again” on plain and verbose requests, even after the unreadable source is paused. |
| gettxout_stays_unsure_when_one_source_names_an_unreadable_spender | One or two unreadable spender claims keep the answer null despite two unspent votes. A readable false spender still earns a ban. |
| fees_combine_across_sources_and_disagreement_raises_an_alarm | Median; a tenfold liar's urgent fee is capped at 2× the others; alarm above 2× |
| two_sources_agreeing_on_a_high_urgent_fee_are_believed | Two of three saying 200 sat/vB give 200 |
| stale_fee_quotes_stop_counting | A fee quote more than 15 minutes older than the newest no longer caps a fresh one; one quote left raises `fee-single-source` |
| fee_quotes_dont_expire_when_nobody_refreshed | With no refresh at all (slow polling), quotes age together and still answer; no single-source alarm |
| a_quarantined_source_doesnt_bring_back_stale_quotes | Setting aside the only fresh source leaves zero contributors in status and the existing errors response from estimatesmartfee |
| fee_quotes_that_stop_coming_raise_an_alarm | No source answering with fees for 15 minutes raises `fee-stale` (the last figures are still served); it clears when they come back |
| a_zero_fee_quote_isnt_a_second_opinion | A source answering 0 doesn't count, so `fee-single-source` fires |
| a_fee_disagreement_at_the_justice_target_raises_the_alarm | Agreement at 6 blocks but a split at 1–2 blocks (LND's justice target) still raises `fee-disagreement` |
| a_rate_limited_source_cools_off_while_the_others_carry_on | 429 + Retry-After: no requests while cooling, back afterwards |
| clean_text_removes_ascii_and_c1_controls | Control characters, escape bytes and U+0085 are dropped |
| clean_text_removes_unicode_line_and_paragraph_separators | U+2028 and U+2029 are dropped |
| clean_text_removes_bidi_overrides_and_isolates | U+202A-202E, U+2066-2069 and direction marks are dropped |
| clean_text_removes_zero_width_and_invisible_format_characters | Zero-width and invisible format characters are dropped; ordinary text survives |
| a_header_ahead_of_our_clock_waits_without_blaming_anyone | Our clock 3 h behind: two explorers offering the next block aren't blamed (6d5393f quarantined both for 24 h), a `clock-behind` warning goes up, and once the clock is fixed the block is followed, synced, and the warning goes |
| a_run_ending_in_a_header_ahead_of_our_clock_keeps_the_headers_before_it | A catch-up whose last header is too new keeps the ones before it, blames nobody, and one source alone raises no clock warning |
| a_saved_chain_ahead_of_our_clock_is_kept_until_the_clock_catches_up | A restart with our clock behind the saved tip waits with a `clock-behind` warning (6d5393f threw the saved chain away), then resumes it |
| a_source_whose_tip_never_connects_does_not_count_towards_synced | An explorer whose tip never lands on our chain doesn't count towards "synced", not even at the start (6d5393f counted it), and is flagged lagging after 30 min; once its tip lands, it counts again |
| a_retry_after_longer_than_the_backoff_cap_is_honoured_up_to_an_hour | Paused time: a Retry-After of an hour is honoured in full (6d5393f asked again at 10 min), and one of a week is cut to an hour |
| while_our_clock_looks_behind_a_long_retry_after_is_cut_to_the_backoff_cap | Paused time: while `clock-behind` is up, a Retry-After that could be an HTTP date read against our clock is cut to 10 min |
| a_saved_chain_ahead_of_our_clock_asks_no_explorer_until_the_clock_catches_up | No pinned checkpoint: while the saved chain waits for our clock, three more rounds ask no explorer for tip heights, hashes, headers or blocks (4d7ea63 re-proved the checkpoint first each round); once the clock is right it resumes at 6 |
| a_source_that_leaves_our_chain_is_flagged_as_off_it | An explorer that followed us to 12 and switches to a tip it can't serve is flagged after 30 min with "hasn't been on our chain" (on 4d7ea63 its old height hid it) |
| the_clock_behind_warning_goes_when_the_sources_that_raised_it_stop_answering | Three explorers raise `clock-behind`; NTP fixes the clock as two of them stop answering, and the warning goes (on 4d7ea63 their stale flags kept it up) |
| sources_behind_the_spend_cannot_vote_unspent | Two explorers stuck below the block that spent an output can't vote "unspent" (their tip is below ours); with the one current explorer paused, `gettxout` answers null |
| sources_one_block_behind_the_spend_cannot_vote_unspent | A spend mined privately in our tip block, with two explorers one block behind and the one at our tip paused: they can't vote "unspent" (a voter must be at our tip), so `gettxout` answers null |
| a_spender_that_vanished_from_the_mempool_is_not_a_lie | A spender the explorer can no longer serve (replaced or evicted) makes `gettxout` null without marking the explorer bad |
| a_voter_caught_lying_in_the_same_call_does_not_count | An "unspent" voter marked bad while `gettxout` fetches the funding tx no longer counts toward the two votes |
| a_current_source_that_fails_its_outspend_makes_gettxout_null | An explorer at our tip whose outspend lookup fails (a Tor hiccup) might know of a spend the other two missed, so `gettxout` answers null |
| a_source_whose_tip_we_cannot_place_cannot_vote_unspent | An explorer that moves to a tip whose header it won't serve can't vote "unspent" (a spend could be in that block), and isn't marked bad for it |
| a_source_left_on_the_losing_branch_cannot_vote_unspent | Two explorers left on the losing branch of a reorg never saw the winning branch's spend, so with the third paused `gettxout` answers null |
| a_current_source_cooling_off_makes_gettxout_null | Decided behaviour: while an explorer at our tip is inside its Retry-After, we don't ask it and `gettxout` answers null (fail closed), without sending it a request |
| a_source_that_keeps_naming_spenders_it_does_not_have_is_marked_bad | An explorer that names a spender and then says it doesn't have it, three times in a row, is marked bad (one or two can be RBF races, and a spender it does have starts the count again); once it is quarantined, the other two agree and `gettxout` answers again |
| two_sources_serving_the_same_unreadable_block_blame_nobody_and_raise_the_alarm | Matching unreadable bodies are refused without blame. The upgrade warning reaches `getblockchaininfo`. |
| one_source_alone_serving_an_unreadable_block_is_not_banned | One unreadable copy and one withheld block give a warning without a ban. |
| an_unreadable_copy_is_not_blamed_when_another_block_is_tampered_with | The warning and error limit the absence of blame to unreadable copies. The tampered block earns a ban. |
| unreadable_blocks_that_differ_between_sources_blame_nobody | The warning reports different bytes and accuses neither source. |
| an_unreadable_block_beside_a_proven_copy_bans_only_its_source | A proven fallback is served and only the unreadable supplier is banned. |
| a_proven_copy_in_a_later_lookup_blames_nobody_late | Proof on a later request clears the warning without blaming an earlier supplier, in either source order. |
| an_unreadable_copy_never_lifts_another_ban | A prior ban for tampering keeps its reason and alarm through refusal and later proof. |
| an_unreadable_best_chain_block_still_warns_on_an_unchanged_tip | A refusal below the tip survives another poll and clears when the tip advances. |
| the_unreadable_block_alarm_clears_once_a_later_block_is_proven | Advancing the tip clears the warning. At 599 seconds the remembered refusal raises it again without another download. |
| transaction_refusals_cannot_evict_a_block_refusal | After 1024 distinct transaction refusals, the block warning remains unchanged and a repeat request costs no download. |
| expired_transaction_refusals_make_room_without_losing_a_fresh_block_refusal | After 1023 transaction refusals expire and a new block clears their warnings, fresh refusals preserve the block warning and its download suppression. |
| a_source_is_asked_once_for_a_body_it_already_served_unreadable | Three polls and three retries cost no repeat download. After ten minutes a fresh transfer succeeds. |
| a_late_unreadable_reply_returns_the_block_another_lookup_proved | A second lookup proves the block during the first lookup's last download. Both callers get the same cached block without blame. |
| a_remembered_refusal_does_not_use_the_old_block_fallback | When a stream stalls below the checkpoint, the backup slot goes to the remaining source with a readable body. |
| a_remembered_refusal_during_get_tx_leaves_the_old_block_fallback_free | A transaction lookup sees a remembered refusal while an old block streams. A third source supplies the backup at 30 seconds. |
| getmempoolentry_retries_an_unreadable_transaction_instead_of_reporting_absence | Fresh and remembered refusals give a retryable error after one download. An unknown txid still gets -5. |
| an_unreadable_saved_tip_warns_until_its_work_is_exceeded | A restart at height 1 keeps the warning through the saved height of 3 and clears it at height 4. |
| finding_a_transaction_in_a_verified_block_clears_its_refusal | A broadcast follow-up finds the transaction in a verified block and clears the warning without a new tip or a ban. |
| a_body_confirmation_clears_our_broadcast_refusal_before_the_first_check | Fetching the block clears the transaction's decode warning before a follow-up or transaction lookup can clear it. |
| serving_our_pending_broadcast_clears_its_transaction_refusal | Both plain and verbose lookups clear the warning when they serve our own verified broadcast. |

## broadcast_and_rpc.rs: broadcasts and the bitcoind RPC (226)
| Test | Checks |
|---|---|
| status_counts_every_request_each_source_was_sent | Counts a poll while it is in flight. Compares all three counts per explorer with fake calls through startup, polling, block and output lookups, and broadcast. Repeated status reads leave counts unchanged. |
| request_counts_roll_off_after_an_hour_and_a_day | After an idle hour only the new poll counts for that hour. After another idle day both windows are empty and the total matches the fake's calls. |
| a_paused_source_counts_no_lookups_but_still_counts_broadcasts | Alice's counters stay fixed while Bob answers polls and a lookup. Alice's broadcast adds one request. |
| a_request_refused_at_dispatch_by_a_pause_is_not_counted | Alice pauses while a fee lookup waits for a token. The token check sees the pause expire, then the clock steps back. The final pause check refuses the lookup and all three counts still match Alice's calls. |
| wallet_and_failed_requests_are_counted_too | Transport errors, rate limits and isolated Electrum proof requests count once each. Attempts blocked locally by cooldown add nothing. |
| request_counters_survive_a_clock_that_jumps | A poll a day back keeps recent calls together. Returning to the starting time ages them all out. Jumps ahead ten years and to the maximum clock value leave only the new calls in both windows. The total stays exact. |
| request_windows_recover_after_the_clock_jumps_ahead_and_back | After a jump ten years ahead or to the maximum clock value, a poll at the corrected time counts immediately. The hour and day windows expire again and each total matches the fake's calls. |
| pausing_sources_skips_polls_and_votes_without_weakening_agreement | One paused explorer gets zero calls while the other two follow a new block and agree on an old one. Pausing another drops synced and refuses an uncached old-block vote. Resume brings the first explorer back. |
| a_paused_source_starts_a_fresh_lag_timer_after_resume_or_expiry | A paused explorer raises no lag warning while peers advance. Pausing clears an existing warning immediately, and both resume and expiry start a fresh 30-minute timer. |
| a_source_pause_expires_at_the_minute_and_validates_duration | Rejects invalid durations, accepts 24 hours and resumes requests at exactly 60 seconds for a one-minute pause. A fresh node loading the saved state has no pause. |
| pause_rpcs_require_login_and_status_distinguishes_a_pause | Both methods require login. The cookie and fixed login work, names match exactly and must be unique, help documents the methods, and status shows the operator pause separately from quarantine. |
| a_pause_stops_a_poll_already_waiting_for_its_request_slot | A tip poll queued for a rate-limit token sends zero requests when the explorer is paused before dispatch. |
| paused_sources_get_broadcast_posts_but_no_follow_up_reads | The paused explorer accepts a broadcast over both RPC and Electrum, while the broadcast watch only reads from the active explorer. |
| two_paused_confirmed_rejections_return_already_in_chain | Two paused explorers report a transaction already in chain. All three receive the POST, and RPC returns error −27 despite the active explorer's rejection. |
| mempool_entry_uses_verified_bytes_and_prevout_values | One explorer supplies the entry. Transaction size, weight and replaceability come from the decoded transaction, and the fee comes from a txid-checked parent. First-seen time and height survive a later tip. |
| mempool_entry_keeps_our_broadcast_time_and_height | The entry uses the original broadcast watch time and height and lists the watched parent. Dropping the transaction from both explorers makes the next lookup return −5. |
| mempool_entry_for_our_broadcast_uses_our_witness_not_the_explorers | Both explorers pad the witness. The entry keeps our wtxid, weight, vsize, ancestor and descendant sizes, broadcast time and height. One sighting and one parent lookup suffice. Neither source is marked bad. |
| mempool_entry_for_our_broadcast_still_needs_an_explorer_sighting | Both explorers forget our broadcast and report it unconfirmed. One raw lookup per source finds no copy and the RPC returns −5. |
| getrawtransaction_answers_our_pending_broadcast_from_our_own_bytes | Both explorers swap a witness byte. Plain and verbose reads return our original bytes, the verbose hash matches our wtxid and the plain read makes zero raw requests. |
| mempool_entry_requires_more_than_an_unconfirmed_status | A 404 and an unknown status of unconfirmed yield −5. Only the latter triggers a raw transaction lookup. |
| mempool_entry_refuses_a_proven_confirmation_despite_a_stale_sighting | A best-chain Merkle proof takes precedence over another explorer still listing the transaction as unconfirmed. |
| mempool_entry_refuses_mismatched_transaction_bytes | A transaction whose bytes hash to another txid is refused with −5. |
| mempool_entry_bounds_parent_lookups_and_zeros_unknown_fees | Four distinct parents cost four raw lookups. Five parents skip fee lookups and return zero. |
| hybrid_watches_at_55_seconds_and_logs_the_late_refusal | Alice accepts at 1 s. The watch is absent at 54.999 s and present when the RPC succeeds at 55 s. Bob’s refusal at 90 s is logged without transaction hex, and a newer witness keeps its bytes and send time. |
| hybrid_waits_for_fast_sources | Alice accepts at 1 s and Bob refuses at 4 s. Both have answered when the RPC succeeds at 4 s. |
| hybrid_a_first_acceptance_at_56_waits_for_every_answer | The RPC first sees an acceptance at 56 s, stays pending, and succeeds at 90 s. |
| hybrid_acceptance_at_the_cutoff_qualifies | An acceptance at exactly 55 s qualifies for the early reply. |
| hybrid_a_late_waiter_uses_the_shared_completion_time | A sender completes Alice’s POST at 54 s. A shared waiter next polled at 56 s replies immediately. Each explorer receives one POST. |
| hybrid_waiter_sees_the_recorded_acceptance_before_the_first_waiter_runs | A sender records Alice’s acceptance at 54 s. At 56 s a second shared waiter is polled before the first and replies at once from the recorded slot. Each explorer receives one POST. |
| hybrid_a_disqualified_acceptance_at_the_cutoff_cannot_start_a_watch | Alice accepts and is then caught serving a bad block. Bob’s late refusal determines the RPC error, and the mempool stays empty. |
| hybrid_64_callers_share_posts_and_only_16_drain | Of 64 identical calls, 16 succeed at 55 s and 48 at 90 s. Each explorer receives one POST. |
| hybrid_requires_permission_and_the_same_runtime | A node without permission and a node running on a different runtime both wait for the 90 s POST. Both also send on a plain executor. |
| explicit_retries_post_to_every_usable_explorer_and_renew_the_watch | After both explorers accept, a retry sends to both again and renews the saved lifetime. The original first check stays due. |
| a_corrected_witness_goes_to_both_explorers | Both explorers receive the original and corrected bytes for the same txid. The pending entry holds the correction. |
| a_status_sighting_never_suppresses_an_explicit_post | One explorer sees a transaction in its index after refusing the POST. Both explorers still receive every explicit retry. |
| concurrent_identical_sends_share_each_sources_answer | Two callers share the slow POST, including a refusal. The explorer that has already answered receives both calls. |
| a_retry_starts_fresh_after_a_post_has_hung_for_35_seconds | A retry sends after 35 seconds of a 90-second stall and finishes within three seconds when its own POST answers. |
| a_late_post_leaves_the_newer_in_flight_post_shareable | A retry shares the slow POST at 29 seconds and sends fresh at 30. After the old POST finishes, another caller still shares the newer POST. |
| an_acceptance_stops_counting_if_its_source_is_disqualified | A source accepts, then serves a bad block before its peer refuses. Both the waiting call and a retry report refusal. |
| a_late_first_submission_cannot_replace_a_newer_witness | While one first submission waits, both explorers receive a corrected witness. The late answer leaves the corrected bytes in the watch. |
| a_correction_is_saved_even_when_the_original_finishes_first | Both submissions overlap. The original finishes first, then the correction reaches both explorers and its bytes are saved for restart. |
| broadcast_rpc_chooses_each_rejection_code_and_message_locally | Both explorers supply −27 for every reason. Their messages determine the RPC error. Two exact chain claims yield Core’s −27, while unrelated text containing `txn-already-confirmed` yields −26. |
| two_confirmed_rejections_return_core_error_unless_a_peer_accepts | Two explorers report confirmation using different messages. The RPC returns −27 with Core’s exact UTXO message when the third explorer refuses, and the txid when it accepts. |
| one_confirmed_rejection_returns_missing_inputs | One HTTP 400 chain claim yields −25 missing inputs when the other explorer supplies −27 with unrelated text or a confirmation message on HTTP 404 or 500. |
| only_http_400_duplicate_replies_count_as_already_known | Each of the four duplicate messages succeeds on HTTP 400 and logs at info. HTTP 404 and 500 with the same messages fail. |
| a_status_failure_records_only_a_local_description | A failed transaction-status GET (from `getmempoolentry`, on the polling circuit) records the HTTP status and a fixed local description in the source’s last error. |
| header_mismatch_diagnostics_omit_the_unverified_candidate_hash | A false tip and mismatched header produce a warning and a source alarm. Both omit the explorer’s candidate hash. |
| refusal_diagnostics_only_expose_locally_chosen_reasons | Each refusal warns with the txid, configured source, code and local reason. Logs, status and the RPC response keep the explorer's text and witness-sized secret private. |
| only_a_synced_best_chain_watch_answers_already_in_chain | A synced watch answers −27 locally. A stale node relays, and both explorers receive the transaction after a reorg. |
| a_late_rpc_answer_preserves_the_disconnect_resend | A slow RPC carrying another witness spans confirmation and a disconnect. The saved bytes still match the proven transaction and both explorers receive the mandatory resend. |
| broadcast_goes_to_every_source_and_succeeds_if_any_accepts | Every source is sent it; one acceptance is success |
| when_every_source_rejects_the_error_is_bitcoinds_own | The caller receives the locally chosen Core-compatible missing-inputs code and reason. Bad hex returns -22. |
| a_source_that_forgets_a_broadcast_gets_it_again | Re-sent after the 60-second check. After a verified unconfirmed sighting, a single raw 404 triggers another resend. |
| minute_by_minute_renewals_preserve_the_unseen_alarm | With only one explorer holding the transaction, repeated RPC renewals leave the five-minute alarm due and then active. After a restart the clock starts again (it isn't saved) and the restore check raises the alarm five minutes later. A new witness restarts the clock, and a check that finds both explorers holding the transaction clears the alarm. |
| an_explorer_that_keeps_dropping_a_broadcast_stops_counting_as_seen | The first re-send counts. The second raises a warning, starts the not-seen clock and re-checks every minute. Reading the transaction clears both alarms. The explorer holding the transaction can skip alternate status reads. |
| a_long_held_broadcast_survives_one_check_where_explorers_are_busy | Held by both explorers for an hour, then one check where one is unreachable: no alarm (the clock starts at that check, not at the first send). |
| a_refused_resend_then_an_accepted_one_still_counts_as_seen | A refused re-send followed by the first accepted one counts as seen, with no forgotten warning. |
| repeated_already_in_the_chain_claims_dont_hide_a_dropped_broadcast | Both explorers drop the transaction and answer "already in the block chain" to every re-send without ever showing it: the first claim counts, repeats don't, and both the forgotten warning and the not-seen alarm fire. |
| a_short_drop_recovers_before_the_alarm_with_minute_checks | An explorer drops the transaction, refuses two re-sends, then takes one: the node keeps checking every minute inside the five-minute window, so no false alarm. |
| garbled_raw_reads_dont_hide_a_dropped_broadcast_forever | Both explorers answer the raw read with garbage: that counts as not holding it, and the not-seen alarm fires. |
| a_refused_raw_read_says_nothing_either_way_like_any_status_below_500 | After one good check, repeated 206 or 400 replies from both explorers on raw transaction reads leave the check count unchanged and the not-seen alarm off. |
| a_status_5xx_round_is_unknown_not_a_drop | A round where both status reads get a 503 is unknown: no not-seen alarm. |
| a_reorg_long_after_confirmation_doesnt_raise_an_instant_alarm | A reorg removes the confirming block long after it was mined: the not-seen clock starts again at the reorg, no instant alarm. |
| an_unconfirmed_status_for_a_missing_broadcast_triggers_a_resend_and_alarm | The missing explorer reports unconfirmed and returns 404 for the bytes. It gets the transaction again after 60 seconds and continued refusal leaves the broadcast unseen by that explorer. |
| an_unconfirmed_broadcast_is_seen_after_one_raw_read_per_check | A verified unconfirmed sighting at the same tip costs one raw read on the next check. Status is sampled again for a delayed index, and a new tip brings back the verified confirmation path. |
| an_unproven_confirmed_claim_does_not_count_as_a_broadcast_sighting | An explorer that never took the transaction claims it confirmed in a block off our chain. The claim is checked with one raw read, the explorer gets the transaction again, and the not-seen alarm still fires. |
| a_failed_raw_read_after_a_status_is_unknown_not_a_refusal | After a good check, both explorers answer the status but fail the raw read with a 5xx. That round counts as unknown: no re-send and no false not-seen alarm. |
| already_in_the_chain_on_a_resend_counts_as_a_sighting | An explorer whose index lags its node has no bytes, and the re-send answers "already in block chain". It counts as having the transaction, so no alarm. |
| a_different_transaction_does_not_count_as_a_broadcast_sighting | Bytes for another txid leave the alarm active and quarantine the supplier for 24 hours. |
| a_timed_out_raw_follow_up_is_unknown | A 90-second raw transaction timeout leaves the last completed check unchanged, sends no POST and raises no drop or source-bad alarm. |
| a_404_after_35_seconds_still_triggers_a_resend | Both explorers evict the transaction. Each takes 35 seconds to return a 404 and another 35 seconds to accept the re-send. Both acceptances count toward clearing the alarm. |
| too_few_sources_seeing_a_broadcast_raises_a_critical_alarm | Fewer than two after 5 min means an alarm |
| a_verified_block_body_confirms_our_broadcast_without_asking_an_explorer | One block download confirms the broadcast immediately. No transaction lookup or resend occurs, and the saved watch remains at depth one. |
| the_block_follower_confirms_our_broadcast_in_the_same_poll | On regtest the follower downloads the body once after the header connects and confirms the broadcast without a wallet request or a clock advance. |
| a_signet_block_confirms_our_broadcast_when_its_header_connects | Signet verifies block 331314 before connecting its header. The cached body then confirms our broadcast without another download, transaction lookup or resend. |
| our_mempool_answers_agree_at_every_step_around_a_block | Checks agreement among `getrawmempool`, `getmempoolentry` and `/status` after a send, while the body is withheld and after verification. |
| getmempoolentry_that_proves_our_confirmation_records_it | One RPC call proves the txid, obtains the block and returns −5. The transaction immediately disappears from the mempool list and status. |
| getmempoolentry_rechecks_a_watch_removed_during_the_fee_lookup | A body six blocks deep removes the watch while the RPC reads a parent. The RPC returns −5 and the mempool list is empty. |
| getmempoolentry_tries_a_ready_prover_when_the_first_body_stalls | A second explorer supplies the body before the RPC timeout. All three mempool views show the transaction gone. |
| getmempoolentry_keeps_the_pending_entry_when_both_bodies_stall | Both body downloads share a 30-second deadline. The RPC returns our pending entry and the list and status still include it. |
| a_one_block_reorg_returns_a_body_confirmed_broadcast_to_pending | A heavier branch drops the confirming block. All three views show the transaction again, both explorers receive it again and the alarm clock restarts. |
| a_reorg_back_onto_a_block_we_hold_confirms_again_without_a_download | Reconnecting a cached block restores its confirmation with no block download, transaction lookup or resend. |
| a_reorg_onto_a_branch_that_also_holds_it_moves_the_confirmation | When a new branch mines the same transaction at a different height, its verified body moves the confirmation before any resend. |
| a_block_without_our_transaction_changes_nothing | An unrelated body leaves the broadcast listed and the first status request to each explorer due at 60 seconds. |
| a_body_off_the_best_chain_confirms_nothing_and_sends_nothing | Fetching a known side branch's block leaves the broadcast pending and schedules no resend. |
| the_block_bytes_replace_ours_when_the_witness_differs | A changed witness confirms the same txid. RPC and saved state keep the mined bytes. One warning names both wtxids without exposing transaction hex. |
| a_mined_copy_with_a_stripped_witness_still_confirms_and_is_logged | A mined copy with no witness replaces our witnessed copy, logs both wtxids once and causes no alarm or resend. |
| an_exact_mined_copy_logs_no_witness_warning | Mining the exact witnessed transaction confirms it without a witness warning. |
| after_a_reorg_our_watch_holds_the_copy_that_was_mined | Pins today's behaviour for a follow-up in the watch. After a reorg, getrawtransaction, getmempoolentry and the re-send use the mined witness even when both explorers still hold the original bytes. |
| a_disconnected_proof_keeps_our_witness_for_the_resend | A delayed block with a stripped witness arrives after a reorg. The watch keeps our witness, logs no mismatch and resends immediately. |
| the_not_seen_alarm_is_unaffected_by_block_checks | Empty blocks leave the five-minute alarm on schedule. The confirming body clears both the not-seen and forgotten alarms. |
| a_body_confirmation_retires_our_replaced_broadcast | Mining our replacement stops follow-up on the original, including resends and alarms. |
| a_reorg_that_mines_our_replaced_original_confirms_it_from_the_body | A heavier branch mines the retired original. Its downloaded body confirms the original and retires the replacement before either is resent. |
| a_cached_body_restores_our_only_watch_after_a_conflict_disconnects | A third party's spend retires the last watch. A reorg onto our cached block confirms the original without a lookup or resend. |
| a_first_check_waiting_for_a_slot_skips_a_body_confirmed_watch | A fourth first check waits behind three others. A body confirms all four, so the queued check makes no requests. |
| a_body_cancels_automatic_posts_waiting_for_source_budget | A body arrives during the budget wait and stops both a resend after a 404 and a final send at 14 days. |
| an_explicit_send_sharing_a_queued_resend_still_posts_after_confirmation | An explicit retry sharing a queued automatic send still reaches both sources once and leaves the watch confirmed. |
| a_check_in_flight_when_the_body_lands_does_not_undo_it | A delayed confirmation and a stale 404 arrive after the body. The watch records one confirmation and sends nothing again. |
| a_proven_broadcast_is_watched_until_six_confirmations | A single status read and a verified proof hide the transaction from our mempool without a raw transaction read. Its bytes stay in state through five confirmations and are retired at six. |
| a_broadcast_aged_59_seconds_is_checked_during_the_poll | A transaction one second short of its first check gets resent while headers are still arriving. |
| an_rpc_broadcast_during_the_poll_gets_its_first_check | A transaction submitted through RPC during catch-up gets resent in the same round. |
| a_proof_on_the_replaced_branch_resumes_follow_up | While the heavier fork loads, a proven transaction is hidden from the mempool and RPC reports its confirming block. Both explorers still report the disconnected block. Each gets one explicit resend, including the explorer that rate-limits the first attempt. |
| a_new_rpc_broadcast_gets_checked_during_a_slow_backlog | Two batches of 20 transactions occupy three slots while one explorer takes 89 seconds to answer. A new RPC broadcast gets the fourth slot, and the healthy explorer receives its re-send within 75 seconds of submission. |
| a_disconnect_resend_skips_a_slow_backlog | While 40 transactions are due and one explorer takes 89 seconds per answer, the healthy explorer gets the disconnected transaction again within 29 seconds. |
| an_offline_peer_does_not_hide_eviction_after_a_disconnect | One explorer stays offline after a disconnect. The other accepts the resend, evicts the transaction, and receives it again on the next 15-second scan. |
| forty_due_transactions_leave_room_for_headers_and_resends | With 40 missing transactions and one request slot per second, the next header request and the first 404-triggered POST both start within 7.5 seconds. |
| forty_disconnected_watches_reserve_only_four_posts_ahead_of_a_header | A reorg disconnects 40 watches with one explorer offline. Across overlapping scans, exactly four POSTs reach the healthy explorer ahead of the tip poll’s header request. Later scans deliver the other 36 in batches of four. |
| a_confirmed_watch_rejects_testmempoolaccept_locally | The RPC returns `txn-already-known` for a watch without making any explorer requests. |
| a_witness_cannot_hide_a_64_byte_merkle_leaf | A broadcast with a 64-byte base stays pending even when a witness makes it longer and the explorer reports its txid confirmed. |
| an_all_cooling_check_stays_due | A skipped check leaves both saved counters alone. The five-minute alarm fires and follow-up resumes when the cooldown ends. |
| final_rejections_count_once_and_rate_limits_wait | A 429 and a cooling source leave the final send due. Each explorer's rejection counts once across retries. |
| a_final_send_retries_502s_without_counting_them_as_rejections | A final refusal and two successive 502s leave the watch active. Only the unavailable explorer is retried, and a subsequent refusal retires the watch. Two 502s on an ordinary RPC send still return the same Core-compatible error. |
| a_slow_source_cannot_delay_another_sources_resend | A healthy explorer gets the missing transaction within two seconds while another explorer takes 80 seconds to answer. The next check is due ten minutes after the first one started. |
| a_renewal_during_a_status_request_gets_a_fresh_first_check | An old result cannot change the active alarm or postpone an RPC renewal. The renewed entry gets checked at 60 seconds. |
| an_accepted_renewal_survives_a_concurrent_final_round | A renewal starts before day 14. With either the renewal or the final round finishing first, the saved transaction keeps its new lifetime. |
| expiry_waits_until_a_final_send_can_go_on_the_wire | The transaction survives expiry while every source is cooling or unreachable. The first reachable final send retires it. |
| expiry_replaces_the_unseen_alarm_only_if_every_final_send_failed | Retirement clears the unseen alarm. If every final send was rejected, the txid gets a warning. |
| a_stale_checkpoint_is_catching_up_until_a_live_poll_finishes | At startup and restore, an old local tip reports critical catch-up until a poll reaches a source’s tip, including when a source supplies only the tip hash. |
| a_lost_broadcast_is_resent_during_a_long_tip_poll | Within 12 seconds the source that lost the transaction receives it again. The source reporting a confirmation above our tip counts as seeing it. |
| a_stale_tip_is_reported_while_the_round_is_polling | The stale-tip alarm is visible during a slow header request and clears when the round proves a fresh tip. |
| an_expiring_broadcast_gets_one_last_send_to_every_usable_source | At 14 days each usable source gets one final send. Overlapping checks send once. The log counts sources tried and accepted without including the transaction bytes. |
| test_accept_refuses_a_spent_input_and_allows_a_fresh_one | `testmempoolaccept` from local checks |
| before_a_checkpoint_chain_calls_answer_warming_up | -28 until started; `getnetworkinfo` reports a version LND and CLN accept |
| getblockchaininfo_looks_like_a_synced_unpruned_bitcoind | `pruned=false`, not in IBD, progress 1.0 |
| blocks_headers_and_hashes_over_rpc | `getblockhash`, `getblockheader` (both forms), `getblock` 0 and 1 |
| batches_unknown_methods_and_fees_over_rpc | Batches, -32601 for wallet calls, `estimatesmartfee`, parse errors |
| send_then_see_it_in_our_mempool_and_spending_lookup | `sendrawtransaction`, `getrawmempool`, `gettxspendingprevout`, `getrawtransaction` |
| the_http_server_requires_the_cookie_or_rpc_password | 401 without the right login; cookie and user/password both work; `/status` |
| deployment_info_says_taproot_like_bitcoin_core | `getdeploymentinfo` lists taproot (and the `TAPROOT` script flag), which LND v0.21 requires |
| old_blocks_below_the_checkpoint_are_answered_when_sources_agree | `getblockhash`, `getblockheader` and `getblock` below the checkpoint (LND's birthday search); 0 confirmations; genesis header |
| old_blocks_fail_closed_when_sources_disagree_or_only_one_answers | Disagreement refuses and raises an alarm, which clears once they agree; one answer is never enough |
| old_block_lookups_ask_two_sources_once_even_when_asked_twice_at_once | Two hash answers and one header per old height; concurrent requests share it |
| a_missed_old_block_lookup_is_retried_once_after_its_backoff | A source that misses once (Tor) is asked again after its own backoff, not sooner; the lookup is answered |
| an_old_block_lookup_is_retried_only_once_then_fails_closed | A source that misses twice: one retry, then a refusal (one answer is never enough) |
| a_long_retry_after_is_respected_and_not_waited_out | A 10-minute `Retry-After` is honoured: no second request, and the RPC call isn't held open |
| a_retry_after_of_exactly_the_cap_is_waited_out_then_retried | A 15 s `Retry-After` (the cap) is waited out, then the source is asked again |
| two_of_four_is_not_a_majority_for_old_blocks | A 2-1-1 split is refused: two votes must also be more than half |
| retries_arent_cut_short_while_an_answer_could_still_change_the_outcome | The retry round only stops early when the answers still out can't change the result (2-2 is refused, not 2-1 taken too soon) |
| sources_that_stop_answering_dont_clear_a_disagreement_alarm | Only agreement clears the alarm, never silence |
| not_found_for_an_old_block_is_an_answer_and_not_retried | "Not found" is an answer, not a miss: no retry |
| a_bad_old_header_marks_its_source_and_the_honest_copy_is_used | A header that doesn't hash to the agreed block marks its source bad |
| a_lone_dissenter_is_outvoted_for_old_blocks_but_reported | Two votes and a strict majority win; the dissent is still reported |
| a_chain_block_offered_as_an_old_one_is_refused | A block on our proven chain can't be served as an older height |
| the_checkpoints_parent_is_answered_from_the_checkpoint_not_a_vote | The block below the checkpoint is answered as the parent the checkpoint names, its header fetched by hash; explorers agreeing on another block there aren't even asked (c8b7481 voted first) |
| amounts_are_written_with_eight_decimals_like_bitcoin_core | Amounts go out as `0.00001000`, which Core Lightning's `bcli` requires |
| an_unknown_method_is_listed_once_on_status_and_still_answers_not_found | An unsupported method still gets -32601; `/status` lists each name once, sorted, batches included |
| known_methods_never_appear_in_the_unsupported_list | Supported methods are never listed as unsupported |
| invalid_method_names_share_one_value_free_label_in_status_and_logs | Invalid names share one `<invalid>` label in status and logs. Names may contain 1 to 32 lowercase ASCII letters, digits or underscores. All-hex names of 16 or more characters are rejected. |
| the_unsupported_list_is_capped | At most 64 distinct names are kept |
| params_never_appear_on_status | Request params never reach `/status` |
| an_oversize_batch_gets_one_error_and_nothing_is_processed_or_listed | A batch over 256 requests gets one -32600 error and nothing is run or listed; 256 still works |
| unsupported_means_not_in_our_list_whatever_the_answer_was | A supported method receives local −26 when an explorer supplies −32601. Only the unknown method asked during warm-up appears on the list. |
| the_log_says_when_an_operator_pauses_or_resumes_a_source | Each success logs the cleaned configured name with the pause duration and expiry or prior pause state. Invalid names and durations produce no operator log. |
| the_log_names_the_method_but_never_the_params | Captured logs contain the method name and never the params |
| a_full_unsupported_list_warns_once | Reaching 64 names logs one "list is full" warning; the list never grows past 64 |
| an_unauthenticated_unknown_method_gets_401_and_is_not_listed | Over HTTP, no or wrong login gets 401 and the name isn't listed; a good login lists it |
| every_supported_method_is_known_to_the_dispatcher | Every name in `SUPPORTED` is dispatched (never -32601) |
| raspiblitz_stop_requires_cookie_and_replies_during_warmup | A missing or wrong cookie gets 401 without requesting shutdown, and the library entry points refuse stop. With the cookie, the full Core reply (with its Content-Length) arrives before shutdown is signalled, even during startup. |
| raspiblitz_stop_in_a_batch_answers_everything_before_shutting_down | A batch with stop and uptime gets one array with both answers before shutdown is signalled. |
| raspiblitz_validateaddress_checks_network_checksums_and_scripts | Signet and regtest each accept P2WPKH, P2WSH, P2TR, P2PKH and P2SH with the expected script bytes and flags. Mainnet and cross-network witness addresses, garbage, a bad checksum and overlong input are rejected. Uppercase bech32 is accepted and echoed lowercase; an unknown witness version (v2) has no isscript field, like Core. |
| raspiblitz_getnettotals_has_cores_unlimited_upload_shape | Zero byte counts, Unix milliseconds from the test clock, Core's unlimited upload fields, and all three methods in `help`. |
| basic_auth_matches_only_complete_credential_pairs | Either complete login works, including a colon in the password. Mixed pairs, partial matches and incomplete fixed-login settings fail. |
| repeated_login_failures_warn_privately_until_a_quiet_minute | Only failed RPC POSTs with Basic credentials count. A paused monotonic clock controls the rolling window, quiet expiry and log throttle across wall-clock jumps. Status and logs exclude credentials and request bodies. |
| a_client_hanging_up_doesnt_stop_the_broadcast_or_its_watch | The client gives `sendrawtransaction` 5 seconds (like LDK Node) and hangs up while one explorer is still slow. That explorer still gets the POST, and the transaction is still watched. |
| a_broadcast_spent_by_a_confirmed_conflict_is_retired_quietly | Another spend of the same output is mined and proven on our best chain. One refused re-send later the broadcast is retired: no alarm, out of our mempool and gettxspendingprevout, no more POSTs, a log line naming the spender, and none of the lookups use the polling circuit. |
| a_conflict_that_is_only_in_a_mempool_doesnt_retire_a_broadcast | An unconfirmed conflict could still lose, so the broadcast stays watched and the not-seen alarm still fires. |
| our_own_replacement_quiets_the_original_until_it_confirms | An RBF replacement sent through the RPC takes the original's place: one entry in our mempool, and the replacement is the spender. The original is still offered to explorers that dropped it (one may have refused the replacement) but raises no alarm, and it's let go once the replacement confirms. |
| broadcast_follow_ups_use_isolated_circuits | A follow-up check opens one isolated session per explorer and makes zero calls on the polling circuit. |
| a_parent_and_child_sent_one_by_one_are_both_resent_to_a_source_that_dropped_them | The Zeus and Core Lightning CPFP path: a parent then a child through `sendrawtransaction`. One explorer drops both and refuses orphans; within five minutes it holds both again, with no alarm. The child's txid sorts first, so that explorer refuses it once as an orphan, and the test checks it did (three POSTs of the child). |
| a_follow_up_circuit_doesnt_count_toward_the_polling_circuits_health | A follow-up's fresh circuit failing to build doesn't cool the source or set its last error, and a follow-up that works doesn't refresh its last good answer. |
| a_newer_send_only_one_explorer_took_doesnt_drop_the_older_one | Only bob took the first version and only alice took the bump. When bob drops the first version, it is re-sent to him. |
| conflict_lookups_need_a_missing_inputs_refusal_and_run_once_per_block | A 20-input sweep refused with "txn-mempool-conflict" costs no outspend lookups. Refused with "missing or spent inputs", it looks at a few inputs a check until all 20 have had one lookup, then none again on the same tip. |
| a_reorg_that_drops_the_conflict_brings_the_broadcast_back | After retiring a broadcast for a mined conflict, a longer branch without the conflict puts it back in our mempool and re-sends it. |
| shutdown_waits_for_a_hung_up_send_past_the_drain_cap | Sixteen hung-up sends fill every drain, and a seventeenth hangs up too. Shutdown still waits until the slow explorer has the seventeenth and it's watched. |
| conflict_lookups_are_capped_per_check | A 500-input sweep whose parent was evicted is refused for missing inputs on every re-send. One check costs at most 8 outspend lookups per explorer and finishes in seconds, so the explorer's polling keeps its budget. |
| a_liar_cant_retire_a_broadcast_with_a_proof_that_doesnt_check_out | One explorer holds our transaction; the other refuses it for missing inputs and names a real spend of our input "confirmed" in our tip block, with another transaction's Merkle proof. The broadcast stays in our mempool and the not-seen alarm is raised. |
| a_liar_cant_retire_a_broadcast_with_a_mined_transaction_that_doesnt_spend_its_input | The same, but the named spender is really mined in our tip block, with a valid proof, and spends nothing of ours. |
| a_liar_cant_retire_a_broadcast_with_a_block_off_our_chain | The same, but the spender is real and its proof valid, in a block at our tip's height that isn't on our chain. |
| a_hung_up_send_is_watched_as_soon_as_one_explorer_takes_it | Alice takes a send at 1 s, bob would answer at 90 s, and the client hangs up at 5 s. At 7 s it's already in our mempool and in the saved state, so a shutdown then doesn't lose it. |
| a_replaced_parents_child_is_quiet_too | We send a parent, its child and a replacement of the parent. The explorers drop the parent and the child: only the replacement is listed, nothing spends the parent's output in our view, and no not-seen alarm is raised for either. |
| a_failed_conflict_lookup_is_retried_on_the_same_tip | A conflict is mined but the first lookup's circuit fails on both explorers. The next check, with no new block, looks again and retires the broadcast quietly. |
| testmempoolaccept_uses_an_isolated_circuit | `testmempoolaccept` looks up its inputs on one fresh circuit per explorer, never the polling one. |
| testmempoolaccept_proves_a_mined_spend_off_the_polling_circuit | An input already spent in our tip block is refused for missing inputs, and the spender's status, Merkle proof and bytes all come over the lookup's own circuit. |
| a_follow_up_fetches_the_confirming_block_off_the_polling_circuit | When a follow-up proves our transaction mined in a block polling couldn't fetch, it fetches that block on its own circuit. |
| pausesource_takes_minutes_as_text_the_way_bitcoin_cli_sends_them | Minutes as a numeric string work (positional and named), with the same 1-1440 range; blank, padded, fractional, negative, word and overflowing strings get -8 |
| lnds_getinfo_probe_gets_method_not_found_without_a_warning | `getinfo` gets -32601 and HTTP 404 with no WARN and no `/status` listing; other unknown methods still warn and are listed |
| an_empty_fixed_password_is_no_login_at_all | With an empty fixed password (built directly, past the config check), `user:` and `:` get 401 and the cookie still works |
| getpeerinfo_has_every_field_bitcoin_cores_readers_expect | Each healthy explorer has Core's full shape (services, last send/receive at its last answer, conntime at start, zero counters, empty inflight and permissions) with the old fields unchanged; `network` only when the server was given the sources' routes |
| a_missing_login_is_refused_before_the_body_is_read | A stalled 2 MB body without a login gets 401 at once (paused clock) |
| idle_and_trickling_connections_are_closed_after_30_seconds | Over in-memory pipes with `rpc::serve`: a head trickled one line every 10 s is closed at 30 s; a kept-alive connection can send again at 29 s and is closed 30 s after its last answer |
| a_slow_body_gets_408_but_a_slow_answer_is_not_cut | A logged-in client that stalls its body gets 408 at 30 s; a 40-second broadcast still gets its txid |
| silent_connections_cannot_lock_a_logged_in_client_out | 264 connections that never send anything don't hold up LND: a new logged-in connection and one already open both answer at once (paused clock). The oldest silent connections are closed to make room; the newest 63 stay open |
| a_client_picked_for_eviction_keeps_its_connection_once_it_logs_in | LND's request head is waiting when 64 silent connections arrive, so it's picked to make room before the server has read it. It still logs in, its body arrives later and it gets its 200, and the kept-alive connection answers again |
| a_request_already_sent_survives_a_burst_of_silent_connections | A whole request (CLN's bitcoin-cli style) is waiting when 64 silent connections arrive: it's answered, and one more connection then closes only the oldest silent one, so the cap still holds |
| a_body_cut_short_is_a_bad_request_not_too_large | A logged-in request whose body stops short (the client closes its side) gets 400, not 413 |
| getrawtransaction_keeps_asking_until_a_confirmation_is_proven | An explorer whose index lags and still shows a mined tx as unconfirmed doesn't hide the other explorer's proof: both rotation orders give the block hash. Two explorers that don't know a txid give -5; lookups that only failed give -1 ("try again"), never -5 |
| getrawtransaction_never_calls_an_unprovable_confirmation_unconfirmed | A tx confirmed below the checkpoint, with no walk yet, gets -1 instead of an answer without a block hash. A claim for a block that isn't on our chain doesn't block the other explorer's "unconfirmed" |
| test_accept_ignores_one_explorers_unconfirmed_spend | One explorer showing a made-up, unconfirmed spend of the input doesn't make `testmempoolaccept` say missing inputs |
| test_accept_allows_an_rbf_replacement_of_our_own_broadcast | A fee bump (same input, new txid) of our own unconfirmed broadcast is allowed; the explorers' mempool rules decide when we post it |
| one_explorers_unconfirmed_is_not_enough_to_call_a_tx_unconfirmed | One explorer's "unconfirmed", with the other paused, gives -1 for verbose `getrawtransaction`, for someone else's tx and for our own broadcast |
| test_accept_fetches_a_spender_only_once_its_confirmation_is_proven | For a fee bump of an unconfirmed three-input sweep, `testmempoolaccept` asks each explorer for one status per input and never fetches the spender's bytes |
| verified_bytes_come_back_when_every_status_lookup_fails | With every status lookup failing, verbose `getrawtransaction` gives -1 but non-verbose (through the RPC) gives the bytes, of our own broadcast and of someone else's tx, with no status lookups |
| non_verbose_getrawtransaction_gives_bytes_without_a_block | Non-verbose `getrawtransaction` (LDK's default) gives our own broadcast's bytes with one or every explorer paused, and a tx below an unwalked checkpoint |
| unconfirmed_and_unknown_count_only_from_explorers_at_our_tip | Two explorers stuck below the tx's block can't call it unconfirmed while the current one is paused (-1). Their "not found" for our tip block's coinbase gives -1, not -5, verbose or not, and so does a tx only a failing explorer knows |
| explorers_left_on_the_losing_branch_cannot_call_a_tx_unconfirmed | Two explorers on the losing branch, whose block 6 holds the tx too, can't call it unconfirmed on ours (-1 while the winning explorer is paused) |
| gettxout_names_the_script_type_and_descriptor_like_core | Ten mined outputs pin the type, checksummed descriptor, hex, assembly and address, including a v2 witness program and a pay-to-anchor output. The outer reply stays unchanged. |
| commitments_are_never_read_as_keys | A v2 commitment shaped like a key and an invalid taproot point get address descriptors. Invalid or hybrid public keys and a multisig with an invalid point get raw descriptors. |
| odd_scripts_get_a_type_and_never_break_gettxout | Checks witness boundaries, empty scripts, 10,000 bytes of mostly empty pushes and malformed data outputs. PUSHDATA1/2/4 keys give multisig with a raw descriptor. Nonminimal counts and 290 keys declared as 20 give nonstandard. A direct 1-of-17 gives a multi descriptor. |
| an_unspent_vote_cast_before_the_explorer_saw_our_tip_does_not_count | Two explorers say "unspent" before seeing our tip's spend. Catching up during the lookup still gives `gettxout` null |
| a_gettxout_that_straddles_a_new_block_answers_unsure | A new block spends the coin while `gettxout` waits. The call returns null without an error and a fresh lookup proves the spend |
| a_not_found_cast_before_the_explorer_saw_our_tip_is_not_final | Two explorers say "not found" before seeing the tx in our tip. Even if both catch up before the last reply, plain and verbose `getrawtransaction` give -1 |
| an_unconfirmed_vote_cast_before_the_block_is_not_final | A mempool tx is mined while the status lookups are in flight. Verbose `getrawtransaction` gives -1 or the proven block hash |
| two_explorers_at_our_tip_still_answer_and_cost_no_extra_requests | With two current explorers, checks the unspent output and best block, an unconfirmed tx and -5 for an unknown tx. Counts every request and checks one outspend per explorer |
| a_voter_that_falls_off_our_tip_mid_call_does_not_count | One of two unspent voters moves to a same-height fork during the funding lookup. Our tip stays put and `gettxout` gives null |
| gettxout_rejects_unspent_votes_left_at_the_old_tip | A third explorer shows us the block that spends the coin. Both unspent voters stay at the old tip and `gettxout` gives null |
| getrawtransaction_rejects_unconfirmed_votes_left_at_the_old_tip | Only one explorer sees the block that mined the tx. Verbose `getrawtransaction` gives its block hash or -1 if that explorer already answered |
| an_unconfirmed_vote_cast_before_the_explorer_saw_our_tip_is_not_final | Two explorers see our tip only after saying "unconfirmed". Their early replies give -1. A vote cast while a source is marked bad still fails when its ban expires |
| an_unspent_voter_that_cools_off_during_the_funding_lookup_does_not_count | A tip poll rate-limits one of two voters. Even with proof of the funding tx, `gettxout` gives null |
| an_unspent_vote_does_not_revive_when_the_voter_returns_to_our_tip | Two unspent voters leave our tip and return before the last reply. Our tip still spends the coin and `gettxout` gives null |
| a_not_found_cast_while_banned_does_not_count_after_the_ban_expires | An explorer at our tip says "not found" while banned. Even if its ban expires before the last reply, plain and verbose `getrawtransaction` give -1 |
| an_explorer_paused_while_its_outspend_is_in_flight_makes_gettxout_unsure | An explorer at our tip is paused while its outspend answer is on the way. That `gettxout` gives null, and the next one answers from the other two |
| an_explorer_that_withheld_the_last_block_waits_for_its_next_poll | One signet explorer withholds the last block and another supplies it. Plain and verbose `getrawtransaction` give -1 for an unknown tx until we poll the first explorer again, then -5 |
| a_not_found_is_not_final_when_our_own_tip_moves_during_the_lookup | Two explorers stay at block 5 while a third moves our tip to 6. Plain and verbose `getrawtransaction` give -1 for an unknown tx in every source order tested |
| a_poll_that_changes_nothing_keeps_the_unspent_votes | Both explorers show the same tip again during the funding lookup. `gettxout` returns the unspent output with four confirmations |
| a_voter_that_stops_following_us_and_returns_on_the_same_tip_does_not_count | One voter reports a tip with no header and returns to our unchanged tip. That `gettxout` gives null and the next call returns the output |
| electrum_history_waits_for_an_explorer_with_no_height_of_its_own_at_our_tip | One explorer has no height of its own for our tip. Electrum history is refused with error 1, "not enough explorers answered for this address yet", and `getrawtransaction` gives -1 for an unknown transaction. After that explorer's next poll, history returns `[]` and `getrawtransaction` gives -5 |

## big_limits.rs: large witnesses, blocks and RPC bodies (23)

These generated regtest spends test which bytes are passed on. The fakes do not judge whether a spend could be mined or relayed by a real node.

| Test | Checks |
|---|---|
| the_builders_hit_bitcoins_limits_exactly | Both scripts use an unknown witness version. Mixed witness items bring the spend to 400,000 weight units and the committed block to 4,000,000. |
| a_max_weight_unknown_version_spend_is_broadcast_byte_for_byte | The router returns the txid and both explorers receive exactly the hex passed on by the client. |
| testmempoolaccept_passes_a_max_weight_unknown_version_spend | Uppercase and lowercase hex give the same local preflight answer, virtual size and distinct txid and wtxid. Neither call broadcasts. |
| getrawtransaction_returns_the_big_spend_whole | Plain and verbose reads reproduce the spend in the mempool and after mining. Checks every witness item, output address and the effect of specifying a block hash. |
| gettxout_shows_an_unknown_version_output_then_null_once_the_big_spend_is_mined | Checks output scripts and addresses for versions 2 through 16. After mining, gettxout checks the spender's inputs and returns null. Separate verbose reads prove the confirmation through both explorers. |
| gettxout_never_says_unspent_with_missing_or_wrong_proofs | Missing and false proofs both leave the output null. A false proof also gets its source marked bad. |
| the_suites_own_merkle_proof_for_the_big_spend_passes_and_tampered_ones_fail | Builds and verifies the spend's branch in the full block. Changing a sibling, position, txid or header breaks the proof. |
| validateaddress_accepts_unknown_version_addresses_and_pins_the_128_character_rule | Versions 2 through 16 include 40-byte programs and omit isscript. The parser sees 128 characters. The length guard rejects 129, so a future address longer than 128 would be called invalid. |
| one_weight_unit_over_the_standard_limit_is_still_passed_to_the_explorers | A 400,001-weight spend is passed on unchanged to both explorers. |
| a_64_byte_non_witness_part_is_refused_by_preflight_and_proofs_but_still_broadcast | Preflight and the proof checker refuse the 64-byte base even with a large witness. `sendrawtransaction` still passes the spend to both explorers. This test records the gap for a later lane. |
| a_many_input_spend_stays_inside_the_normal_request_budget | With 4, 5, 9 and 101 parents, checks the default buckets, preflight cost per input, four-parent fee limit, eight conflict lookups per source and the next poll. History reads the parents and lists the 9-parent spend. It omits the 101-parent spend after reading only the child. |
| verify_block_accepts_a_max_weight_block_and_refuses_tampered_copies | Verifies every byte of the full block. Flipped and stripped witnesses break its commitment. A short body fails to decode. |
| todays_block_proof_still_checks_the_commitment_one_weight_unit_over | Today's proof checker authenticates a 4,000,001-weight body and still catches a changed witness. It does not enforce the block weight limit. |
| a_bad_big_block_marks_its_source_and_only_the_honest_copy_is_cached | A flipped witness, stripped witnesses, a short body or a changed coinbase gets the source marked bad. Only the other explorer's copy is served and cached once available. |
| todays_getrawtransaction_can_return_a_swapped_mined_witness_without_a_block_hash | Today's plain and verbose reads can return a changed witness with the same txid. Naming the block selects its committed copy. |
| one_size_refusal_still_returns_the_txid_without_leaking_the_transaction | One explorer refuses for size and the other takes the spend. The logs and the RPC error on retry omit the first 40 and 80 hex characters, the last 80 and the previous output's txid in wire order. |
| sixteen_max_weight_blocks_are_fetched_once_and_served_from_the_cache | One poll connects 16 blocks. Two rounds of getblock return every byte with one download per block. Reusing spends across blocks tests transport and the cache only. The same coins are spent 16 times, so this cannot establish spend validity. |
| a_max_weight_sendrawtransaction_body_fits_the_rpc_body_limit | The body fits below the RPC limit and contains the hex exactly once. Its size equals the hex length plus the JSON overhead. Both explorers receive the same bytes. |
| the_rpc_body_limit_is_exactly_two_mebibytes | A padded 2,097,152-byte request gets 200. One more byte gets 413 and an empty body. |
| an_oversized_body_sent_in_chunks_is_still_refused | Without Content-Length, 64 KiB chunks followed by one extra byte still get 413. |
| a_broken_or_stalled_body_never_dispatches_a_partial_broadcast | Even complete JSON waits for the end of the body. A stream error gets 400 and a stalled stream gets 408 on paused time. Neither broadcasts. |
| an_oversized_body_without_a_login_gets_401_not_413 | The router returns 401 without polling the oversized body. |
| a_batch_of_two_big_broadcasts_fits_and_three_do_not | Two distinct spends are passed on and return two txids. The three-spend batch exceeds the byte limit and gets 413 before any broadcast. |

## saved_state.rs: restarts (27)
A 30-block regtest chain with a retarget every 16 blocks, checkpoint at 20, so the node walks back to 10.

| Test | Checks |
|---|---|
| a_resumed_node_is_synced_after_its_first_tick | The first round resumes the saved chain and reports synced when both explorers confirm its tip, without fetching headers again |
| a_fresh_node_follows_the_tip_on_its_first_tick | The first round advances from checkpoint 20 to the explorers' tip at 30 and reports synced |
| a_stalled_genesis_lookup_is_retried_on_the_next_tick | A third explorer stalls on genesis. Two healthy explorers confirm the saved tip in the first round, and the third gets its second genesis request in the next round. |
| a_restarted_node_resumes_from_its_saved_state | Saved after following to 30 and walking back; a new node loading it starts at tip 30 with the same walked headers, fetching no headers at all |
| a_restart_keeps_headers_proven_below_the_new_floor | Raising or removing the configured floor preserves saved headers without fetching them again. |
| a_version_one_file_resumes_its_pending_send | A hand-encoded version 1 file resumes its transaction at the first deadline. Saving before that check reproduces the fixture byte for byte. |
| a_saved_watch_returns_as_pending_and_is_proven_again | A watch saves as a v1 pending entry. On restart, a fresh check recovers the mined transaction from the verified block even if the saved witness changed. No resend occurs. |
| restoring_a_queue_staggers_the_first_checks | An overdue queue of 40 transactions starts in batches after restart, with every entry checked within a minute. |
| a_pending_broadcast_survives_a_restart | A broadcast saved before the restart is in our mempool after it, and is re-sent to an explorer that never had it at the first follow-up |
| a_tampered_saved_chain_is_discarded_and_the_node_starts_fresh | One header's time changed (checksum fixed up): the checks at start catch it, the whole state is dropped with `saved-state-discarded`, and the node follows the chain anyway |
| a_corrupted_or_cut_off_file_is_refused | A flipped byte, a cut-off file and junk are refused at load with the warning; the node starts from its checkpoint |
| saved_state_for_another_checkpoint_or_network_is_ignored | Saved from checkpoint 20 but now pinned at 22: ignored; saved for signet but running regtest: refused |
| a_forged_saved_chain_whose_tip_cant_be_proven_is_dropped | Four headers with valid links and proof of work but no block anywhere, added to a saved chain: only the checkpoint and walk are kept, then the explorers' chain is followed (b4a0aa0 kept the forged tip) |
| without_a_pin_the_saved_checkpoint_is_proven_again | With no pinned checkpoint the saved one is proven like a fresh bootstrap: as saved it's used; a real block saved at the wrong height is dropped and the node bootstraps afresh (b4a0aa0 trusted it) |
| walked_hash_lookups_match_the_vector_after_push_restore_and_reset | Compares every hash lookup against the walked vector after walking, restoring the state, and replacing the chain. |
| a_fresh_checkpoints_retarget_waits_for_the_saved_walk_to_link | The retarget at 144 stays held until the walk from the new checkpoint reaches the saved branch. It then proceeds with zero header requests for the saved tip. |
| a_fresh_checkpoint_reuses_only_linked_saved_ancestors | After 300 blocks of downtime, a new checkpoint reuses saved walked and best headers with zero requests for their hashes. Covers a partial fork, a disjoint saved range, a damaged link, and walking on below the saved range. |
| saved_ancestors_the_walk_will_never_reach_are_released | With no wallet floor and no walk needed, saved headers from before the break can never link, so they are dropped instead of staying in memory. |
| a_stale_saved_tip_is_replaced_at_startup | A saved tip more than two days old: pinned, the checkpoint and walk are kept and the chain is followed again; not pinned, a fresh checkpoint immediately reuses its saved ancestors |
| too_few_answers_keep_the_saved_state_for_the_next_round | With no pinned checkpoint and one explorer down, the failed start skips the tip walk. The expired pending broadcast is visible and resent during warm-up, and the next round proves and resumes the saved chain once both explorers answer (427a364 threw it away). |
| a_restored_node_isnt_synced_until_two_tips_connect | Right after resuming it isn't "synced"; after one round, with both explorers' tips on its chain, it is |
| the_saved_tip_is_proven_by_another_source_when_one_lies | The first explorer serves a tampered tip block; the second one's copy proves it and the saved chain is kept (427a364 dropped it) |
| restored_follow_work_fetches_each_recent_body_once_before_wallet_reads | Restoring the tip and warming its five predecessors costs six raw-block requests in total. A second poll and the first wallet lookup use the cached bodies. |
| fresh_follow_work_warms_six_bodies_across_the_checkpoint | Starting with a checkpoint and no walked headers, the worker follows verified parent hashes to warm all six bodies. A wallet lookup finds all six coinbase payments. |
| a_retired_broadcast_survives_a_restart_and_comes_back_after_a_reorg | A broadcast retired for a conflict mined at 31 is saved. After a restart it's proven retired again with no alarm, and once a longer branch drops the conflict it's back in our mempool and re-sent. |
| closing_the_terminal_window_saves_the_state_before_the_exit | The real program on regtest, with its output closed the way a closed window closes it, gets SIGHUP: it exits cleanly and writes the state file that the test had deleted |
| under_nohup_a_closed_window_changes_nothing | Started with `nohup`, it ignores SIGHUP and keeps running. SIGTERM then stops it and saves. |

## src/main.rs: the program itself (13)
| Test | Checks |
|---|---|
| hybrid_shutdown_leaves_the_saver_free_and_waits_at_most_30_seconds | The periodic save writes the accepted transaction while shutdown waits. The final save runs when the drain finishes after 20 s or when the 30 s limit expires. |
| a_cached_login_survives_clean_shutdown_and_crash | The original Basic header still gets the block count after both restarts. The cookie keeps its bytes, owner and mode 0600. The log records one write and two reuses without the password or header. |
| deleting_the_cookie_revokes_only_the_cached_cookie_login | After rotation the old header gets 401. The new cookie and the configured login both work. |
| an_unsafe_cookie_is_refused_and_left_untouched | Public or special permission bits, a second hard link, symlinks (including dangling), a directory and a FIFO all refuse startup with recovery instructions and preserve the entry. |
| a_cookie_owned_by_another_uid_is_refused | Checking the opened file against a different effective UID fails without disclosing or changing its contents. |
| concurrent_starts_share_one_complete_cookie | Two starts racing to create a cookie both get the complete login on disk. |
| losing_exclusive_creation_reuses_the_winner | A valid cookie appears after the initial open. Exclusive creation fails and startup reuses the winner’s bytes. |
| malformed_private_cookies_are_replaced_and_warn_once | Empty, partial, oversized, non-UTF-8, uppercase and wrongly prefixed cookies are replaced with a private single-link file. Each replacement logs the restart hint once. |
| a_new_cookie_with_the_wrong_owner_stays_empty | The pre-write descriptor check refuses a mismatched UID and leaves the file empty. |
| a_new_cookie_recovers_owner_write_permission_after_umask | A newly created descriptor with mode 0400 is set to 0600 before writing. The next startup reuses the cookie. |
| a_recent_empty_cookie_can_finish_writing | Startup waits for a delayed creator to fill an empty cookie and reuses its password. |
| a_changed_cookie_path_is_left_for_reuse | If the path changes after the inode check, the replacement cookie survives. |
| the_state_file_is_private_and_replaced_in_one_step | `state.bin` is written at 0600 through `state.bin.tmp` (a leftover is replaced) and swapped in whole |

## src/esplora.rs: unit tests (25)

| Test | Checks |
|---|---|
| history_pages_parse_only_wallet_fields_and_reject_malformed_rows | Reads the typed fields from Esplora transactions, skips unrelated fields, and rejects malformed hashes, status and fees |
| retry_after_on_a_503_is_a_rate_limit | A 503 with `Retry-After` is a slow-down like a 429; a bare 503 stays a server error |
| retry_after_dates_and_malformed_headers_on_503_and_429 | Both statuses use the deadline in an HTTP date. A malformed header requests the default backoff. |
| only_200_and_203_count_as_a_whole_answer | Reads accept 200 and 203. Other tested 2xx and 3xx answers, 400 and 500 keep their HTTP status, and 404 stays `NotFound`. |
| a_refused_answer_below_400_is_dropped_without_reading_its_body | The bodies of refused 2xx and 3xx answers are never read. A 400 preserves `bad` and counts all three bytes. |
| a_partial_raw_block_is_refused_and_never_marks_the_download_started | A 206 leaves the progress flag clear and the byte count at zero, even when the declared length exceeds the block limit. |
| a_partial_answer_with_no_length_and_no_end_is_refused_at_once | A chunked 206 that closes after one chunk without a terminator leaves the block download unstarted and the byte count at zero. |
| conflicting_length_headers_are_a_transport_failure_whatever_the_status | Conflicting `Content-Length` headers cause a transport failure before the client can act on a 206 or 429. |
| a_partial_transaction_is_refused_even_when_its_bytes_would_parse | A 206 from `/tx/{txid}/hex` fails even when the body is valid hex. |
| every_read_endpoint_refuses_a_partial_answer | All 15 read methods report a 206 as `SourceError::Http`, each using a fresh loopback server. |
| fee_estimates_still_accepts_a_203 | A 203 from `/fee-estimates` yields the single estimate of 2.5 sat/vB for one block. |
| a_redirect_is_not_followed_and_is_a_failed_request | A tip hash read and a broadcast both report a 302 without connecting to the redirect target. |
| a_redirect_with_a_body_costs_no_bytes_whatever_its_length | A tip hash read reports a 302 and counts zero bytes even when the declared length exceeds the limit. |
| a_broadcast_redirect_cut_short_stays_retryable_and_a_read_is_just_refused | A 302 that promises five bytes and sends none leaves a broadcast retryable with `Transport`. A tip hash read reports HTTP 302. |
| a_broadcast_rejection_still_carries_its_reason | A 400 from `POST /tx` with `txn-already-known` gives the reason `already known`. Both 200 and 202 return the supplied txid. |
| only_successful_body_bytes_mark_a_block_started_and_cancelled_bytes_count | A loopback 404 leaves the progress flag clear. The first body chunk of a 200 sets it, and cancelling the download retains its byte count. |
| a_chunked_answer_is_cut_off_at_the_limit_while_streaming | A loopback HTTP server streams 64 MiB chunked with no length: refused as too large, and reading stops within one 64 KiB chunk past 8 MiB (counted on our side) |
| a_block_list_rebuilds_each_header_byte_for_byte | A `/blocks/{height}` list written the way electrs writes it (extra fields included, a version with the top bit set as 3758096384, genesis with a null parent) rebuilds every 80-byte header exactly |
| a_block_list_with_anything_wrong_is_refused_whole | Unknown fields are ignored. Refused whole: `bits` as a float or as hex, a negative or 33-bit version, no nonce, a merkle root or id that isn't hex, a changed field, another block's id, heights going up, skipped, repeated or off by one, no parent above genesis, an empty list, not a list, a list not starting at the height asked for, more blocks than allowed |
| the_block_list_is_asked_for_by_height_and_cut_to_what_we_want | A loopback server sees `GET /blocks/12`; a list of 10 is cut to the 4 asked for |
| an_oversized_block_list_is_cut_off_at_its_own_limit | A loopback server streams a chunked list with no length: refused as too large, and reading stops within one 16 KiB chunk past 256 KiB, far below the 8 MiB allowed for a block |
| the_mempool_ids_are_asked_for_at_the_txids_path | A loopback server sees `GET /mempool/txids HTTP/1.1` and the client parses both IDs in order. |
| a_streamed_mempool_id_list_is_cut_off_at_256_kib | The client rejects a chunked ID list within one 16 KiB chunk past 256 KiB and the server stops sending early. |
| an_oversized_mempool_id_list_is_cut_off_at_its_own_limit | An in-memory HTTP response containing an empty list padded to 256 KiB succeeds. One byte more is refused before the reader takes any body bytes. |
| a_mempool_id_list_requires_distinct_64_digit_hex_strings | Accepts distinct txids and rejects a non-array, non-strings, wrong lengths, non-hex digits and duplicates even with different letter case. |

## header_walk.rs: ten headers a request for the walk below the checkpoint (19)
Fake explorers list blocks like Esplora's `/blocks/{height}` (`bulk_page`), or have no list. Every walked header is checked against the real chain. Each node also has a `witness` source that only vouches for the tip (`tip_only`), so the node counts as synced (the wallet walk waits for that) while the witness stays out of the walk and its counts.

| Test | Checks |
|---|---|
| a_round_proves_ten_times_the_headers_for_the_same_requests | One round of the wallet walk: one header a request proves 64 with 64 header requests (after one list request that finds no list); ten a request proves 640 with 64 list requests and no header requests; two more rounds reach genesis; nobody blamed |
| the_walk_stops_at_its_floor_partway_through_a_list | From 39 down to a floor of 25: two lists, the second used only down to 25 and nothing below it |
| the_required_walk_uses_lists_and_stops_where_the_rules_do | Regtest retargeting every 16: from a checkpoint at 31 the required walk proves 30 down to 16 with two lists and stops there |
| a_list_with_a_changed_field_is_kept_only_up_to_it | A changed nonce or time at entry 3 or 6: exactly the entries before it are kept, the rest come one by one from the same source, nobody blamed, no list asked again for an hour (then asked again) |
| a_list_in_the_wrong_order_is_kept_only_up_to_the_swap | Two entries swapped: the ones before are kept; a reversed list gives nothing and the step falls back to one header by hash |
| a_list_with_a_gap_is_kept_only_up_to_it | A missing entry: only the ones before the gap are kept |
| a_list_from_another_chain_gives_nothing_and_falls_back | A first entry that doesn't hash to the parent our lowest header names, or a valid run starting one block too low: nothing kept, one header by hash instead |
| a_list_with_wrong_heights_is_kept_only_up_to_them | A wrong claimed height at entry 0 or 7: kept up to it |
| an_unusable_list_falls_back_without_blame | A list answered as invalid, HTTP 400 or not found: the walk goes on one header at a time from the same source, nobody blamed |
| a_list_that_fails_in_transit_means_single_headers_for_an_hour | A transport error on a list cools the only source down (nothing more that round); a minute later 64 single headers; after the hour lists prove the remaining 136 with 14 requests |
| a_source_without_lists_falls_back_and_is_asked_again_after_an_hour | No list endpoint: asked once, then single headers only; asked again after an hour, then after two more hours |
| another_source_lists_when_the_first_has_no_list | With one source without lists and one with: 640 headers a round, all from the one with lists |
| a_lie_by_hash_after_a_bad_list_is_still_caught | A source whose list doesn't link and whose header by hash is from another chain is marked bad on the single path; the walk goes on from the honest source |
| a_linked_header_from_a_list_still_needs_valid_pow | Block 5 misses its target although its children name it: the walk proves 19 down to 6 from two lists and stops at 5 |
| a_list_route_that_keeps_failing_falls_back_to_single_headers | A `/blocks` route that always answers HTTP 502, always fails in transit, or always answers HTTP 429 (a limit on that route alone), while single headers work: polled every 11 minutes for six rounds, the first round proves nothing (the failure cools the source down), the next five prove 64 each one header at a time, with one list request in all; nobody blamed |
| a_list_that_never_comes_falls_back_to_single_headers | A list that takes longer than the wallet walk's 30 s round: nothing that round, then 64 single headers in each of the next two rounds and no list asked again |
| a_slow_list_cut_off_by_the_round_isnt_held_against_it | Lists taking 1.4 s each: 21 arrive in the 30 s round and the 22nd is cut off by the round's end; the next round asks for lists again (420 headers, 44 lists, no single headers) |
| failed_lists_come_on_top_of_the_rounds_steps_once_an_hour | One source without lists and one whose list is from another chain: the round takes its 64 steps of one header each, and the two lists that proved nothing come on top (66 requests); the next round sends exactly 64 |
| saved_headers_spliced_in_partway_through_a_list_end_it_quietly | A node walks down to 16, restarts much later at a fresh checkpoint (444), and its lists reach the saved headers partway through one (153 to 144, linking below 151): the rest of that list is dropped quietly, the saved headers 150 to 16 come in without a request, and two more lists reach the floor in the same round (32 lists, no single headers, every header the real one); saved again and restored, the 443 walked headers come back unchanged |

## src/node.rs: unit tests (6, plus 1 in the browser build)
| Test | Checks |
|---|---|
| descriptor_checksums_match_the_published_vectors | Checks BIP 380's `raw`, Bitcoin Core's `wpkh` and rust-miniscript's `pkh` examples, an altered payload and a character outside the descriptor alphabet. |
| historical_fee_summaries_cannot_evict_the_tip_window | Filling the 4,096-entry cache with historical summaries preserves all twelve current best-chain entries at the same capacity. |
| a_body_confirms_a_batch_and_retires_replacements_with_linear_decodes | One body confirms 32 of our broadcasts and retires a replaced original and its child. The remaining watches are decoded at most 34 times in all, and the next recheck asks and sends nothing. |
| hybrid_checks_eligibility_in_configured_order | Bob reports an already-confirmed transaction before Alice accepts. Disqualifying Alice between the two eligibility checks gives the same success with and without the server opt-in. |
| a_list_held_up_by_our_own_budget_isnt_held_against_the_source | At 1 request every 10 s, other lookups have booked the source 50 s ahead, so the wallet walk's list isn't sent before the 30 s round ends: nothing is walked and nothing held against the source; a minute later it's asked for lists again (before the fix, our own wait counted as a slow list and lists stopped for an hour) |
| with_the_signet_check_feature_signet_runs | With the checker built in, a signet node starts and signet's genesis passes |
| without_the_signet_check_feature_signet_is_refused | Only in `cargo test --lib --no-default-features` (the browser build, as CI runs it): every signet block is refused, a signet node never starts and raises a critical alarm; regtest still works |

## electrum.rs: the Electrum TCP protocol (143)
| Test | Checks |
|---|---|
| wallets_negotiate_the_highest_common_version_once | Sparrow, Nunchuk, BlueWallet and Electrum offers, an exact 1.4.1 request, a repeated handshake and disconnect after an incompatible version |
| batches_preserve_request_styles_ids_and_notifications | Mixed 1.0 and 2.0 responses retain their IDs, a notification gets no reply, 100 requests succeed and 101 get an error |
| features_banner_and_static_methods_describe_this_node | Regtest genesis, protocol and server versions, source count, sync status, relay fee, fee histogram and peers |
| header_subscriber_receives_the_new_proven_tip_on_an_idle_socket | The initial tip and the notification both match generated headers, and a partially received ping survives the tip change |
| single_headers_cross_check_old_heights_and_refuse_checkpoint_proofs | Local and cross-checked old headers, a missing vote, an old range, and both checkpoint proof refusals |
| the_deep_walk_waits_until_the_node_is_synced | A stale tip holds the wallet header walk at the checkpoint. Once synced, the node walks back 64 headers. |
| header_ranges_stop_at_the_tip_and_at_2016 | Compares all returned bytes in a 2016-header range, the last two headers, and an empty range above the tip |
| single_headers_wait_for_the_walk_down_to_the_configured_floor | Single and range calls return identical proven bytes or the same three-header wait with zero requests. Below the floor two conflicting votes still refuse the single header. |
| single_headers_and_ranges_agree_during_the_consensus_walk | With no wallet floor but a consensus walk still running, a single header at a height the walk will prove gets the same "still being checked" error as a range, with no two-explorer vote. |
| wallets_read_walked_headers_across_the_checkpoint_without_source_requests | A partially completed walk serves the exact bytes for old and crossing ranges locally, and reports how many headers an earlier range still needs. The next round makes genesis available. |
| fees_use_btc_per_kb_and_signal_missing_estimates | No quotes give -1, 10 sat/vB gives 0.0001 BTC/kB, and the 1 versus 3,899 split serves 0.01 BTC/kB |
| raw_transactions_and_an_unknown_transaction | Verified bytes with verbose left out or false, a non-boolean verbose flag, and an unknown transaction, raw and verbose |
| merkle_branches_verify_in_display_order_and_bad_sources_are_excluded | Verifies the returned sibling and position against the header, refuses a wrong height, and quarantines the source of a bad branch |
| a_merkle_proof_requires_a_verified_transaction_leaf | An authentic 64-byte leaf cannot supply a proof. Both suppliers remain usable. |
| broadcast_reaches_both_explorers_and_cleans_refusals | Both explorers receive the transaction, the wallet receives its txid, and a rejection returns the local reason |
| address_methods_require_a_scripthash_and_unknown_methods_have_a_fixed_error | All six address methods reject malformed scripthashes with -32602, and an unknown method gets -32601 |
| only_loopback_and_private_network_peers_are_allowed | IPv4 and IPv6 loopback, private, link-local and IPv4-mapped addresses, including the edges of the allowed ranges |
| abbreviated_versions_default_to_protocol_1_4 | Empty parameters and a client name alone negotiate 1.4 |
| a_malformed_version_leaves_the_handshake_available | Invalid name and version parameters leave a later valid handshake available |
| legacy_header_subscribers_receive_a_null_id | A 1.0 subscription receives the next tip with a null id |
| oversized_batch_is_rejected_before_decoding_nested_values | A 101-element batch gets the size error even when a nested element exceeds the Value recursion limit |
| batches_allow_at_most_4032_requested_headers | Two 2016-header requests exhaust the batch budget. The next frame gets a fresh budget |
| broadcast_notifications_never_reach_explorers | Both a missing id and a legacy null id suppress a broadcast in a batch |
| peer_and_global_connection_limits_release_on_disconnect | Four connections per canonical IP and sixteen in total. Disconnecting releases a slot |
| refused_peers_and_full_connections_log_once_per_minute | Repeated public peers and capacity refusals each log once per minute without addresses |
| partial_frames_expire_30_seconds_after_the_first_byte | Extra bytes at 29 seconds leave the original frame deadline intact |
| idle_timeout_resets_only_on_a_complete_request | A ping extends the 15-minute idle deadline. A partial frame does not |
| a_blocked_writer_releases_its_connection_after_30_seconds | A duplex client that stops reading cannot keep its connection slot past the write deadline |
| confirmed_witness_bytes_come_from_the_verified_block | Raw transaction bytes with the correct txid and a different witness lose to the mined serialization |
| electrum_relays_preserve_lnd_pending_witness_and_saved_state | Relaying another witness for an LND-pending txid leaves the saved state byte-for-byte intact. Junk fails decoding |
| concurrent_and_recent_relays_post_once_per_source | Simultaneous and recent identical requests share one POST per explorer. After expiry both receive a fresh POST and the pending list stays empty |
| lookup_errors_never_record_echoed_txids_in_status | Ordinary raw-transaction errors retain the HTTP status. Isolated Merkle errors leave shared diagnostics alone. Neither exposes the echoed txid. |
| an_electrum_lookup_flood_leaves_the_next_lnd_lookup_on_time | Twelve wallet lookups compete for four-token buckets. An LND lookup for a transaction held only by explorers fetches raw bytes and both explorers' statuses immediately. Excess wallet requests receive busy |
| only_two_electrum_explorer_operations_run_at_once | Four duplex clients start lookups against delayed sources. Only two reach the explorers in the first interval |
| spare_token_waits_end_at_ten_or_thirty_seconds | At 0.099 req/s even a full bucket returns busy at ten seconds for reads and thirty for relay. Explorer call counts stay fixed |
| old_header_votes_use_only_spare_tokens | A below-checkpoint header lookup times out at ten seconds without dispatching a vote at a configured rate of 0.01 req/s |
| cancelling_a_relay_waiter_keeps_the_same_posts_in_flight | After the fast explorer accepts, cancelling the caller and retrying leaves both explorers with one POST |
| a_relay_reports_the_refusal_when_other_sources_are_unreachable | A cleaned rejection is returned when two other explorers have transport failures |
| malformed_lines_do_not_extend_the_idle_deadline | An invalid request and a blank frame at 899 seconds leave the original idle timeout intact |
| merkle_proofs_use_headers_already_walked_below_the_checkpoint | A proof checks against a locally walked header at height 3 below checkpoint 8 |
| old_header_disagreement_checks_the_remaining_voters | A two-against-two vote below the checkpoint fails after all four answers |
| a_paused_old_header_voter_is_quarantined_when_the_walk_proves_its_vote_wrong | A vote cast before a pause earns a 24-hour quarantine when the walk proves it wrong during the header fetch. The wallet receives the correct header. |
| stalled_electrum_old_headers_keep_the_wallet_deadline | A stalled old-header vote releases the request at the original 45-second wallet deadline |
| an_invalid_reply_cannot_hold_a_writer_past_idle_expiry | A blocked error response at 899 seconds still closes at the existing idle deadline |
| an_ordinary_burst_after_electrum_waits_at_most_one_refill | After an Electrum relay, five simultaneous fee queries reach both five-token sources within one ten-second refill interval while a second relay competes |
| electrum_never_dispatches_while_an_ordinary_caller_is_waiting | An overdue reservation blocks Electrum in a full bucket even after a later ordinary ticket dispatches. Releasing the waiter permits the relay |
| a_stale_status_cannot_hide_a_proven_witness | In both explorer orders, a stale mempool answer and altered witness yield to the transaction in the proven block |
| the_remaining_status_search_uses_the_original_spare_deadline | An unconfirmed transaction returns its verified raw bytes within the original ten seconds when the remaining status request is slow |
| electrum_and_lnd_share_one_block_download | A concurrent LND block request and Electrum transaction lookup return the expected bytes from a single body download |
| electrum_waits_for_a_per_source_block_download_turn | Four ordinary downloads fill both turns at each explorer. A wallet lookup receives busy and the block download counters stay fixed |
| electrum_block_downloads_leave_every_source_a_free_turn_for_lnd | Two wallet lookups needing two slow blocks never hold more than one of a source's two download turns, and only on an idle source, so a following LND getblock waits for one download, not behind Electrum's |
| a_batch_stops_explorer_work_at_120_seconds | Two old-header requests finish, the third is cut short at 120 seconds, and the remaining requests receive busy with their own IDs. Exactly three explorer calls start |
| a_batch_relay_cannot_start_another_post_after_its_deadline | One source receives the relay before the batch ends. A second source exits cooldown after the deadline and receives no POST |
| idle_time_starts_when_the_last_lookup_finishes | Slow single and batched requests start just before idle expiry and get a full 900 seconds of idle time after completion |
| a_header_change_during_a_batch_precedes_the_next_queued_reply | A subscribed client receives the finished batch, the new proven tip, then its already queued ping reply |
| a_history_lookup_flood_leaves_the_next_lnd_lookup_on_time | Twelve wallets request history. Once Merkle checks begin and while a wallet is still waiting, LND gets the expected unconfirmed transaction without waiting. It fetches the raw transaction once and asks each explorer for status once, exactly three requests in all. Wallets receive both busy replies and nonempty histories. |
| lnd_stays_on_time_while_wallet_history_waits_for_a_decode_thread | Two wallets finish their lists but cannot start Merkle checks while the only decode thread is occupied. A thirteenth wallet gets a busy reply without any explorer request. LND gets one unconfirmed transaction during the hold and another after Merkle checks start, while a wallet is still waiting. Each lookup takes no time, fetches the raw transaction once and asks each explorer for status once. Each admitted wallet gets a single history entry for its own transaction. The other ten get busy replies. |
| omission_requires_ten_minutes_and_three_confirmations_and_clears | At ten minutes an omission is quiet at two confirmations and warns at three. The lagging source stays quiet. A repeated omission renews the 24-hour warning. Clean lookups of both the same and another address preserve it until expiry. |
| only_foreign_transactions_and_corrupt_bytes_quarantine_the_supplier | A foreign transaction and substituted bytes quarantine their suppliers. An invalid branch raises a source-specific history warning. |
| three_chain_pages_are_unioned_and_a_failed_second_page_is_incomplete | Both sources page through 60 entries. A cache hit makes no calls, and a failed second page after expiry leaves only one complete source |
| two_hundred_full_pages_cannot_vote_for_completeness | One empty complete list bounds a 5,000-row pager. It stops after at most two chain pages and a mempool read. |
| a_mempool_spend_subtracts_confirmed_funds_and_removes_only_its_prevout | Two confirmed outputs and a mempool spend produce a negative pending delta, one coin and a locally computed fee |
| a_mempool_payment_notifies_between_blocks | A subscriber receives the pending payment's status on the same tip after one shared ID request per explorer. |
| a_round_during_the_first_subscribe_keeps_the_wallet_connected | A poll during the first lookup leaves subscribe successful. The reply or a notification shows the payment, and removal still sends a null status. |
| a_lagging_script_list_gets_another_look_on_the_same_tip | Both ID lists stay unchanged while one address index catches up. The second lookup notifies the wallet and shows 700 sats pending. |
| a_slow_removal_cannot_hide_a_returning_payment | A payment returns while a removal lookup waits 35 seconds for chain pages. The wallet keeps or recovers the payment and its pending balance. |
| an_idle_history_is_invalidated_before_a_new_subscription | A poll finds a payment to an idle script. A subscription inside the old answer's lifetime starts with the paid status. |
| another_wallets_history_lookup_notifies_the_subscriber | After a failed poll and cache expiry, a second client's lookup notifies the first within two seconds without another address request. |
| a_failed_push_recovers_from_another_history_lookup | An address request fails during a push. A successful direct lookup then supplies exactly one notification and no extra address requests. |
| a_failed_refresh_after_another_wallets_lookup_retries_between_blocks | A subscriber fails to refresh after another wallet finds a payment. With unchanged ID lists, one retry after three polls delivers exactly one notification. |
| mempool_notifications_arrive_in_order_one_at_a_time | Two delayed refreshes finish in subscription order, one delay apart. Both notifications match the histories read afterwards. |
| address_subscriptions_retry_failed_tips_and_unsubscribe_stops_notifications | An initial null status survives a failed refresh, the next tip sends the changed status, and unsubscribe succeeds exactly once |
| bluewallet_batches_and_sparrow_subscriptions_use_the_same_proven_payment | Checks all 60 BlueWallet batch replies across 20 hashes, then Sparrow’s version negotiation, tip, subscriptions, history, transaction and proof |
| old_history_requires_a_cross_checked_header_for_wallet_followups | A missing deep-header vote fails closed. After agreement the wallet reuses the authenticated branch with zero explorer calls and retrieves the mined serialization. |
| parent_proofs_set_mempool_heights_and_unknown_parents_are_omitted | A confirmed parent yields height 0, a vouched pending parent yields −1, and a missing parent excludes the receipt from the balance. |
| incomplete_pages_still_contribute_verified_entries_to_the_union | A third source loses its second page. Its 25 proven transactions still appear with two other complete votes |
| unresolved_prevouts_silently_omit_the_pending_transaction | A pending spend with an unavailable prevout disappears from history and both explorers retain their standing. |
| subscription_caps_allow_renewal_and_release_on_unsubscribe_and_disconnect | Five connections fill 5,000 subscriptions. Exercises the global and per-client caps, renewal at capacity, unsubscribe and disconnect |
| a_confirmed_status_cannot_be_downgraded_by_mempool_lists_and_missing_proofs | Two stale mempool indexes and unavailable branches yield a confirmed height inside the local scan window. Outside that window the lookup fails closed. |
| address_notifications_use_each_subscriptions_own_dialect | A single connection receives a legacy null ID and a 2.0 notification for two changed scripts, preserving each wire spelling |
| conflicting_mempool_receipts_cannot_credit_the_same_input_twice | Both explorers vouch for both replacements. The query succeeds with zero pending balance and no coins. |
| saturated_mempools_and_echoed_http_errors_cannot_supply_a_second_vote | A 50-entry response cannot establish completeness, and an echoed HTTP body stays out of diagnostics |
| twenty_one_external_confirmed_parents_give_height_zero | All 21 external parents supply confirmed outputs to the fee calculation and the child has height 0. |
| a_complete_index_on_a_side_branch_cannot_supply_a_second_vote | Moving a source to a shorter fork invalidates a cached vote even with the same local tip. Its complete index also fails a fresh quorum |
| a_spend_revealing_an_unlisted_wallet_coin_fails_closed | An omitted funding transaction pays the script twice. Spending one output fails closed while pending, on four mined retries, and after both the listing and the recent body disappear. |
| first_sighting_of_a_deep_omission_is_quiet | An already three-deep payment starts its own observation period. |
| unknown_status_cannot_vouch_for_a_mempool_credit_or_debit | A liar lists both a credit and a debit. The honest explorer returns unconfirmed for unknown txids and later knows the credit bytes. Both transactions still lack a second address-list voucher. |
| a_cached_or_fresh_vote_from_an_ancestor_tip_is_insufficient | A source rolls back one block on the best chain. Its cached vote and fresh list both lose eligibility. |
| unverifiable_nominations_cost_only_their_listers_a_vote | Missing bytes, an unavailable branch and a false confirmation each exclude the nominator. Two honest lists still return their payment. |
| a_proven_foreign_coinbase_costs_no_proof_requests | An unrelated coinbase immediately disqualifies its lister with zero Merkle reads. |
| history_deadline_includes_in_flight_list_reads | Two 40-second reads hit the shared 60-second deadline and return busy. |
| excess_unique_entries_cannot_buy_a_complete_vote | Against an empty list, a source with 26 exclusive nominations loses its vote before verification exceeds the allowance. |
| a_tip_refresh_refetches_only_lists_and_a_reorg_invalidates_the_position | With the recent blocks cached, a new tip costs exactly four explorer calls, all list reads. After a reorg the same transaction is verified at its new height. |
| a_cooling_third_explorer_does_not_delay_two_current_lists | Two ready indexes finish within one second while a third source observes a 120-second cooldown. |
| each_address_listing_requests_fresh_source_isolation | Two distinct addresses request two isolated sessions per explorer. |
| same_block_coins_follow_block_position_then_vout | Two confirmed payments in reverse txid order retain block position. Two pending payments follow by txid, with all four pairs of outputs ordered by vout. |
| a_branch_from_another_block_is_unusable_without_quarantine | Both sources change forks. Their valid branches for the other block fail quietly. |
| consecutive_tips_refresh_the_least_recent_subscription_first | After one notification per tip, each of three subscriptions has received an update. |
| two_complete_lists_survive_a_runaway_third_pager | A 5,000-row third index cannot exhaust the deadline for two honest complete lists. |
| an_external_parent_proof_suffices_even_when_status_is_missing | A valid Merkle branch and the supplier’s hash at height authenticate a parent despite a missing status. |
| a_supplier_status_on_another_fork_prevents_merkle_blame | An explicit status on a competing fork protects the supplier even when its height endpoint has caught up. |
| an_unvouched_external_parent_cannot_fund_a_vouched_child | A pending external parent known to both explorers lacks address-list vouchers and cannot fund the listed child. |
| an_unresolved_touch_cannot_trigger_a_proof_request | Unknown prevouts on a claimed-confirmed row prevent a proof read. Two independent complete lists still answer. |
| quarantining_a_mempool_voucher_invalidates_the_cached_credit | Quarantining one of two vouchers invalidates a cached receipt while two complete index voters remain. |
| the_external_parent_budget_accepts_one_hundred_and_omits_one_hundred_one | Checks both sides of the external-parent cap using previously verified funding transactions. |
| get_merkle_keeps_the_block_selected_before_a_concurrent_reorg | A reorg replaces the requested block during a raw read. The original request fails quietly. |
| an_unproven_status_from_a_nonlister_cannot_veto_two_mempool_lists | A third source’s unsupported confirmation leaves two independent mempool nominations intact. |
| fresh_mempool_lists_renew_a_checked_receipt_without_refetching_its_ancestry | Renewal costs four list reads across two explorers. Losing one voucher on the next lookup removes the credit. |
| stale_complete_lists_cannot_hide_a_newest_block_spend_or_credit | Both indexes follow the new tip and retain the old lists. A locally verified spend removes an older listed coin and credits an address with two empty lists. |
| fork_switch_between_listing_and_proof_only_raises_a_history_alarm | Both sources list the payment in block A and return branches for block B at the same height. Each gets a history warning and keeps its global standing. |
| history_bad_proof_alarm_clears_on_the_suppliers_next_good_proof | A wrong Merkle branch raises a warning. Empty lists, a timeout and a peer's valid proof preserve it. The original source's valid proof clears it. |
| history_unverifiable_alarm_clears_on_the_listers_next_good_proof | A missing proof for a confirmed listing raises a warning. Empty lists, a timeout and a peer's valid proof preserve it. The lister's valid proof clears it. |
| a_false_confirmation_costs_only_its_claimant_a_vote | An unproved chain nomination leaves two independent mempool nominations and their funded receipt intact. |
| a_foreign_mempool_spend_is_rejected_before_status_or_parent_proofs | A foreign prevout establishes that the spend does not touch the address. Its lister is quarantined with zero status or proof reads. |
| refresh_retries_the_front_subscription_then_yields_after_three_failed_tips | On the first tip only script 7 needs lists and script 8 refreshes locally. The next two tips request 7 before 8. After three failures 8 goes first. |
| two_complete_voters_abandon_an_in_flight_list_or_page | An admitted explorer stalls its mempool list or chain page for 120 seconds. Two current voters finish in under two seconds in both cases. |
| an_over_budget_list_cannot_cancel_the_needed_second_voter | An empty list and 26 exclusive entries still need the slower index. Its overlapping page allows a quorum. |
| a_full_block_authenticates_a_64_byte_payment_and_ages_its_omission | A full block proves a 64-byte receipt and starts its omission timer. Displacing the block prevents reuse for a standalone branch. |
| an_omitted_spend_survives_seven_confirmations_then_loses_its_block | Both lists retain only the funding transaction. Its spend still appears at seven confirmations with no spendable coin. Replacing its block restores the coin even when both lists are empty. |
| a_remembered_nomination_can_be_mined_outside_the_window_without_a_listing | A vouched receipt is mined and later re-mined on a fork. Both confirmations fall outside the scan window. The receipt reuses a proof learned for the spending address, then verifies its new position after the fork with no receipt listing. |
| subscribed_proofs_survive_churn_and_other_scripts_use_a_5000_entry_lru | A live subscription survives more than 5,000 ordinary probes. At capacity, rereading an older script protects it and the next insertion evicts the least recently used script. |
| a_recent_external_spend_excludes_a_vouched_receipt_and_its_child | A verified block spends the receipt’s external input elsewhere. Two stale lists still vouch for the receipt and its child, but the wallet shows no history, coins or balance. |
| a_lagging_mempool_voucher_loses_its_cached_and_fresh_vote | One of two vouchers rolls back one block while two complete indexes stay current. The cached credit disappears immediately and a fresh lookup also returns zero. |
| blockchain_info_and_history_hits_finish_during_tip_updates | Two Tokio tasks each make 1,024 reads while a third advances the tip. Barriers coordinate the readers and writer, and an independent deadline detects a deadlock. |
| correcting_both_indexes_removes_a_below_base_fork_credit | Below the checkpoint, proving the same receipt again after ten minutes preserves its omission warning. When both indexes correct the fork, the receipt disappears immediately and stays absent after the answer TTL. |
| five_thousand_remembered_entries_fit_and_the_next_fails_closed | At 5,000 receipts a reorg replaces one receipt in its existing slot. A 5,001st current receipt triggers “address history too long” on consecutive lookups. |
| a_proven_spend_survives_an_unavailable_unrelated_parent | A verified block and a standalone branch each establish a spend with an unavailable second parent. After two indexes omit it and the block leaves the scan window, both wallet RPCs fail closed. Restoring the parent gives zero balance and no coins. |
| confirmed_accounting_caps_distinct_external_parents_at_one_hundred | A mined receipt with 100 distinct external parents credits 900 sats. At 101 the address returns “address history too long” within the parent request budget. |
| sixty_missing_claims_cost_one_probe_per_lookup_and_expire_per_txid | With 60 invented txids and a fourth explorer offline, three answering explorers receive one raw probe each per lookup. A refresh skips the cached miss and ten-minute expiry permits probing it again. |
| wallet_transaction_followups_use_history_evidence_or_fresh_sessions | A wallet gets mined bytes and a branch with zero requests or new sessions. On a miss, each follow-up sends all its requests through fresh isolated sessions. |
| batches_of_100_are_served_and_101_say_batch_limit_exceeded | A 100-request balance batch gets 100 correct answers. 101 requests get one null-id error reading exactly "Batch limit exceeded", which BlueWallet's client recovers from, and the connection stays usable. |
| verbose_transactions_match_getrawtransaction_alone_and_in_a_batch | A verbose transaction.get, alone and in a three-item batch, equals the RPC's verbose getrawtransaction: hex, inputs, outputs, block hash, 3 and 4 confirmations and block time. An unconfirmed one has no block fields. |
| bluewallet_gets_no_fee_histogram_so_it_falls_back_to_estimatefee | After a BlueWallet handshake (any case) the fee histogram is null, so BlueWallet uses estimatefee. Sparrow and Electrum still get the empty list they require. |
| a_request_for_a_script_being_refreshed_waits_for_the_refresh_not_the_timeout | A get_history for a script whose subscription refresh is waiting on a slow explorer answers in under 15 s instead of "busy" after 60 s. |
| unsubscribing_or_disconnecting_cancels_a_parked_refresh | After an unsubscribe or a disconnect, a refresh stuck in a 50 s explorer call no longer holds an explorer slot: two new lookups both succeed at once. |
| an_explorer_one_block_ahead_is_not_blamed_for_its_newest_payment | Both explorers list a payment in a block we haven't polled yet. The lookup fails without any history alarm, and after our next poll the payment shows at its height. |
| a_failed_old_header_vote_blames_no_explorer_for_its_proof | Below the checkpoint, our own vote for a proof's header fails because the explorer that didn't supply the proof times out. The lookup fails without any history alarm. |
| an_explorer_listing_past_the_next_block_is_still_flagged | One explorer lists and proves a made-up payment 2 or 1,000 blocks past our tip. Only the block right after our tip can be one we haven't polled yet, so it gets history-bad-proof and history-unverifiable; the other explorer gets nothing. |
| an_explorer_that_cannot_back_up_its_own_proof_is_flagged | One explorer proves a made-up payment at a height other than its listing, has no status for it, and answers its own block-hash request with an invalid body or a 500. That's its fault, not ours: history-bad-proof and history-unverifiable. |
| an_explorer_always_one_block_ahead_with_a_made_up_payment_is_flagged | For three rounds one explorer proves a made-up payment in its own block right after our tip, and moves that block up after each poll. Once we have that height and it isn't the block it used, it gets history-bad-proof and history-unverifiable; the other explorer gets nothing. |
| an_explorer_that_fails_its_own_old_header_vote_is_flagged | Below the checkpoint, one explorer proves a made-up payment in its own block, names that block in its listing, then times out on our vote for the block at that height. Failing to name the block its own proof is in gets it history-bad-proof and history-unverifiable. |
| a_bluewallet_balance_batch_over_slow_explorers_gets_every_balance | Explorers take 600 ms a request. BlueWallet's 200-address balance batch gets "Batch limit exceeded", and the same requests sent one at a time (as BlueWallet does next) all get a balance, where the batch used to end in "busy" after 120 s. |
| a_bluewallet_verbose_batch_never_leaves_an_item_without_a_fallback | No explorer will give a transaction's status. A BlueWallet verbose batch never gets an item error BlueWallet can't recover from: it gets "Batch limit exceeded", the confirmed transaction then comes one at a time with 4 confirmations, and the unknown one is an error BlueWallet's unbatched path leaves out. |

## open_wallet.rs: shared block scans and mempool lists (67)

The request counts start after the node follows the new tip and the fixture warms the verified regtest block cache.

| Test | Checks |
|---|---|
| forty_scripts_and_five_quiet_blocks_cost_a_constant_per_block | With 39, 40 or 41 scripts and a different first requester on each of five blocks, each explorer serves one mempool ID list and two lists for the first requester. |
| one_slow_explorer_cannot_hold_the_shared_pass | Two prompt voters finish the sample and a concurrent local answer in under two seconds while the third explorer stalls for 120 seconds. |
| a_lookup_before_the_body_arrives_does_not_use_up_the_pass | With 2 or 40 scripts a cold lookup returns busy. Warming the same tip lets one sample and one poll cover a 700-sat payment. |
| without_subscriptions_the_asking_script_is_the_sample | Only the second and third scripts are requested. The second gets the sole full lookup. |
| a_new_wallet_keeps_shallow_reorg_recovery_beside_an_older_idle_one | Three height-9 baselines share one poll and sample after a fork at height 8 despite an idle height-2 baseline. |
| concurrent_readers_share_the_poll_and_expired_answers_need_new_lists | Three simultaneous lookups share the poll. After 60 seconds a fresh address lookup finds a pending payment on the same tip. |
| a_vouched_spend_of_a_newly_scanned_coin_needs_the_script_lists | A pending transaction spends a coin from the new block. Independent lists confirm the debit, its fee and the removal of the coin. |
| a_paying_block_changes_the_status_without_asking_and_matches_a_full_lookup | A 700-sat payment changes the status without a list request for the paid script. History, status, balance and coins match a fresh node. |
| a_same_block_spend_is_caught_in_block_order | Spending a new coin later in its block and an older coin leaves four history entries, zero balance and no coins, matching a fresh node. |
| reorgs_of_one_and_three_blocks_rescan_and_a_deeper_one_falls_back | One- and three-block forks replace a 700-sat credit with 600 sats at height 10 locally. A seven-block fork needs a full lookup for the same answer. |
| a_missing_block_body_never_gets_a_wrong_answer | A missing intermediate block returns busy without a block download. Warming the cache reveals the payment. |
| an_old_gap_only_disqualifies_scripts_that_need_the_missing_block | Two newer baselines still share the scan when an older script needs a full lookup across a gap. |
| a_locally_scanned_payment_still_obeys_the_external_parent_limit | A payment with 101 external parents goes through the full path and fails closed before any parent fetch. |
| a_hidden_confirmed_payment_still_shows_and_the_sample_alarm_fires | The payment appears immediately. Sampling at three confirmations after ten minutes raises an omission warning only for the explorer that hid it. |
| a_hundred_scripts_on_ten_connections_share_one_pass | Ten clients subscribe to ten scripts each. A payment to one script per client triggers every expected notification with three requests per explorer in all. |
| a_thousand_script_wallet_stays_in_budget | Refreshing 1,000 scripts after a quiet block costs three requests per explorer with no transaction or block reads. |
| a_small_wallet_does_not_pay_for_a_busy_mempool | Two scripts and 30 unrelated IDs cost two byte reads in total on the first block. The next block costs just four script requests per explorer. |
| a_mempool_burst_is_worked_off_over_later_blocks | Four scripts check 60 unrelated IDs ten per block, keeping what is already checked. Block 6 completes the work and is answered locally; block 7 needs no byte reads. |
| the_poll_counts_retries_and_skips_unaffordable_lists | Two scripts allow just one byte request across three explorers for a missing ID. Four explorers get no shared poll. |
| a_timed_out_poll_keeps_the_bytes_already_checked | A timeout during the second byte fetch forces full lookups. The next block needs only the remaining transaction. |
| checked_bytes_from_a_full_lookup_are_not_fetched_again | A full lookup checks a pending payment and its parent. The following poll and fresh address lists reuse both. |
| mempool_ids_need_two_explorers_and_honest_bytes | A single vote costs no byte fetch. Two votes trigger fee and balance checks, and disappearance prompts a fresh lookup. A wrong txid costs its supplier a ban. Unreadable copies force full lookups without blame. |
| an_oversized_or_broken_id_list_falls_back_to_the_old_path | Invalid lists cost no byte reads. For 51 vouched IDs with no bytes, each explorer is tried once for the first ID. Both cases require four full lookups. |
| a_script_baselined_at_an_older_tip_is_rescanned_from_its_own_mark | A quiet script takes the sole sample. Two paid scripts with different baseline heights recover their earlier credits and a shared payment locally. Both histories match fresh lookups. |
| a_cached_mempool_id_is_rechecked_for_a_new_script_without_refetching_it | A previously unrelated transaction pays a newly watched script. Two address lists are still required, and only its parent needs another byte request. |
| history_waits_for_an_explorer_that_has_not_shown_our_tip_at_its_height | With only one height for tip 160, history returns error 1 before opening a session with B. After B's next poll the same request shows the confirmed payment. |
| a_third_explorer_without_a_height_neither_blocks_nor_votes | Delaying A's chain page lets B and C finish first. B lacks a height, so their pending payment stays hidden and A and C establish the confirmed history. |
| a_heightless_explorers_complete_list_cannot_replace_a_failed_chain_page | A's chain page fails. B and C give complete lists, but B lacks a height, so history returns error 1 asking for more explorers. |
| a_slow_heightless_explorer_cannot_hold_up_a_confirmed_payment_proof | The miner's credit at 154 is outside the six cached blocks. A supplies the bytes and C supplies the proof within 60 seconds despite B's 120-second delay. |
| a_proof_waits_for_a_voters_token_before_asking_a_slow_non_voter | A spends its spare token on bytes and C spends its token on a chain page. A voter supplies the proof for height 154 within 60 seconds and B gets no proof request. |
| pinned_a_heightless_explorers_not_found_still_feeds_the_negative_claim_cache | Only A lists a payment and its byte read fails. The two misses from B and C still suppress all three byte reads on the next lookup even though B lacks a height. Both lookups fail. |
| the_timer_polls_an_explorer_only_once_it_has_a_height_for_our_tip | With a live subscription at 160, only A and C get an ID request. After B learns the height, the next round asks all three once. |
| a_new_block_seen_by_both_explorers_in_one_round_keeps_history_answering | Both explorers follow a new block in one poll. The subscribed script's history immediately returns the same pending payment and fee. |
| a_tip_refresh_that_ends_busy_waits_three_rounds_before_its_retry | Both explorers vote, but B's rate limit holds up the scan past its 60-second deadline. The old scan mark survives and the third timer round delivers the payment. |
| a_subscriber_hears_of_a_tip_payment_once_the_second_explorer_shows_the_tip | A payment pending at 158 confirms at 160. The client may hear about header 159 before 160 but gets no script change until B catches up. One timer round then delivers the confirmed status. |
| the_first_poll_after_quorum_returns_wakes_an_empty_subscription | A script empty at 158 first receives a payment in block 160. After B shows the height, one timer round delivers the confirmed status without another block. |
| another_wallets_local_history_hit_notifies_a_refused_subscriber | Two empty subscriptions miss their tip refresh. A second wallet's local hit delivers the confirmed status without address requests or a timer round. The next poll retries only the sample. |
| a_failed_mempool_id_poll_still_retries_a_refused_tip_refresh | B's ID endpoint returns not found for four rounds after it catches up. The first round delivers the confirmed status and the next three cost no more address requests. |
| a_failed_address_retry_waits_three_rounds_even_when_id_polls_fail | A pending payment confirms while B lacks a height. With ID polls failing, the first address retry fails too. The next two rounds stay quiet and the fourth delivers the confirmation. |
| a_retry_refused_again_before_any_request_still_waits_three_rounds | Pausing B after the first wake prevents any address request. B returns before round 2, but the next two failed ID polls stay quiet and round 4 delivers the confirmation. |
| the_timer_backlog_back_off_also_pauses_refused_refresh_retries | A backlog of 2,980 IDs skips five rounds without ID or address requests. The first poll after the pause wakes the refused subscription and delivers the confirmation. |
| an_oversized_id_list_does_not_pause_a_refused_refresh_retry | A list of 4,000 IDs costs no byte reads. The same round wakes the refused subscription and the client receives the confirmation. |
| a_payment_listed_by_two_explorers_shows_within_one_poll | One poll finds a 700-sat receipt. Two ID lists, payment bytes and a full lookup including the parent cost 14 requests in total. |
| a_payment_listed_by_one_explorer_is_not_shown | A lone nomination costs no byte reads. A second nomination triggers the lookup on the next round. |
| a_list_counts_for_two_intervals_and_no_longer | One current nomination and one up to 60 seconds old can trigger a fetch. One millisecond later they cannot. A new tip or loss of voter status discards the vote. Showing the payment still needs two current script lists. |
| a_third_list_can_vouch_after_two_fast_lists_disagree | The third explorer answers 100 ms after two disagreeing lists. Its vote triggers a byte fetch and finds the payment. |
| a_missing_voters_nomination_counts_only_with_two_current_lists | An earlier nomination survives a slow reply. It can support a current nomination only when two lists arrived this round. |
| leaving_and_regaining_the_tip_between_polls_costs_a_vote | A voter falls behind and catches up within one interval. Its earlier nomination cannot authorize a fetch. |
| a_vote_can_expire_while_the_other_list_is_in_flight | A second vote arriving at 60 seconds counts. Starting at 60 seconds and arriving five seconds later does not. |
| bytes_that_do_not_hash_to_the_id_are_rejected_on_the_timer_path | A wrong copy costs the supplier its vote. Retrying requires two remaining voters. With two liars the poll stops after one read. |
| no_polling_while_nobody_is_subscribed | Ten minutes without subscriptions cost no ID requests. The next interval polls after subscribe and polling stops after unsubscribe. |
| one_poll_per_interval_however_many_wallets | With 1, 40 or 100 scripts on up to ten connections, an hour after the baselines costs exactly 120 requests per explorer, all ID lists. Every script still has a cached answer at the end. |
| a_block_gets_its_own_poll_after_discarding_a_timer_round | A block arrives during a five-second byte read. A fresh poll at the new tip leaves only the sample of ten subscriptions needing address requests. |
| a_rate_limited_byte_read_keeps_the_vote_for_the_block_pass | One byte supplier returns HTTP 429. The other supplies both transactions and nine of ten subscriptions use the fast path. |
| a_rate_limited_byte_read_keeps_the_vote_for_the_timer | The same byte limit during a timer poll allows the other explorer to supply both transactions. All ten answers survive their original expiry. |
| a_confirmed_payment_does_not_leave_a_reused_pool_twice | A block confirms a pending payment inside the polling interval. The next round reports no departure and costs no address requests. |
| a_block_scan_can_confirm_a_match_before_the_script_lists_agree | A block proves a payment missing from one address index. The reused poll leaves the locally confirmed answer available without another lookup. |
| a_pass_at_the_same_tip_keeps_the_timers_nominations | A pass five seconds after the timer at the same tip preserves a lone nomination. A second explorer's next list triggers one byte fetch. |
| a_new_block_and_the_timer_share_one_poll | Whichever starts first reserves the interval. A second poll five seconds later costs no list request. At 30 seconds the next poll is due. |
| a_spend_of_a_known_coin_shows_unconfirmed | An outgoing transaction that pays no watched script removes the indexed coin and shows a 700-sat pending debit. |
| a_transaction_irrelevant_to_every_script_is_fetched_once | Ten rounds read the transaction once. When a new script subscribes the next poll matches it from cached bytes. |
| a_flood_of_ids_cannot_buy_more_than_the_fetch_cap | A 3,000-ID backlog costs 20 reads including retries, then skips five rounds. Skipping also works when nobody serves the first ID. Oversized, duplicate and malformed lists trigger no reads. |
| one_flapping_list_cannot_buy_a_look_every_other_round | One explorer repeatedly drops and relists an ID but never lists it by address. Ten polls buy at most four full lookups and never show the payment. |
| an_unresolved_match_shares_the_departure_limit_without_renewing_an_empty_answer | A recent departure defers a repeat lookup after the payment returns. The empty answer still expires, so a direct read finds the payment when both indexes agree. |
| a_vouched_entry_that_disappears_gets_a_second_look | A disappearance triggers a full lookup. Subsequent disappearances wait three intervals per script, and a returning payment cancels a deferred lookup. |
| a_round_that_fails_shows_nothing_and_breaks_nothing | Transport failure, a 60-second rate limit and a stalled source leave status unchanged. The 20-second deadline cuts two slow reads off after one completion. Recovery takes just one more dispatch. |
| an_unchanged_script_costs_nothing_between_blocks | Fifty irrelevant transactions across ten rounds cost 50 byte reads and no script requests, even with a history read after every poll. |

## electrum_limits.rs: Electrum request size and time limits (35)

| Test | Checks |
|---|---|
| a_synthetic_witness_v2_output_transaction_near_the_standard_weight_limit_is_broadcast_and_read_back | A synthetic transaction just under 400,000 weight units has a witness-v2 output and 5,777-byte witness items. It is not a valid spend. Both honest explorers receive it and the read-back matches byte for byte. |
| a_swapped_witness_is_never_served_for_our_unconfirmed_read_back | Two genuine misses give −5. When both explorers change one witness byte, plain and verbose reads ask for a retry and neither source is marked bad. Both reads return the exact bytes once the original copy reappears. |
| our_bytes_are_not_served_without_a_sighting | Both explorers accept the relay and forget it. Two genuine misses give −5. Two transport failures give a retry error. Neither reply includes a result. |
| a_relayed_transaction_mined_with_another_witness_is_read_from_the_proven_block | Without a prior history lookup, both reads return the mined witness. The verbose reply names the block and reports one confirmation. Neither source is marked bad. |
| a_relayed_transaction_mined_with_another_witness_is_not_answered_from_our_side_while_status_is_down | Both explorers supply the mined witness but cannot report the transaction's status. Plain and verbose reads ask for a retry without returning the relayed bytes. The proven block's copy would also be correct. |
| a_slow_second_explorer_cannot_hold_our_read_back_past_the_lookup_deadline | The first explorer supplies a different witness after nine seconds. A 30-second fallback must still yield a retry error within ten seconds of the request. |
| the_first_status_request_also_fits_in_the_lookup_deadline | Both explorers take six seconds per request. After fetching the matching copy, the plain read returns it within ten seconds even if the first status request is still pending. |
| a_read_without_a_sighting_times_out_within_ten_seconds | Both explorers take 30 seconds to supply a copy. The wallet gets a retry error with no result within ten seconds. |
| a_relayed_transaction_is_not_called_missing_when_no_explorer_could_answer | Two transport failures warrant a retry for our relay. A stranger's transaction still gets −5, as does our relay once both explorers report genuine misses. |
| one_miss_beside_a_failure_does_not_call_our_relay_missing | One explorer reports a miss. If the other has a transport failure or sends the wrong txid, our relay gets a retry error. A stranger's transaction still gets −5 with the transport failure. |
| an_explorer_that_already_held_another_witness_makes_our_unconfirmed_read_back_fail | Known limit. A successful relay cannot tell us which witness the explorers kept. Both already held another copy, so plain and verbose reads ask for a retry immediately and again after 60 seconds. |
| another_clients_relay_of_a_different_witness_is_not_served | Both explorers keep witness W1 when a second client relays W2. The first client's plain and verbose reads ask for a retry without marking either source bad. The txid alone cannot tell us which witness is right. |
| a_relay_one_explorer_refused_is_never_served_from_our_side | One explorer keeps W1 and accepts W2. The other rejects W2. The relay returns the txid, but when both show W1, plain and verbose reads ask for a retry without returning W2. |
| an_honest_copy_is_taken_after_a_swapped_one | The explorers trade places. Both reads return the bytes we relayed, with three raw requests in all and neither source marked bad. |
| a_cached_wallet_copy_with_a_swapped_witness_is_not_served | Raw request counts show that history fetched the swapped copy and the successful read fetched the original bytes again. Reads ask for a retry while only the swapped copy is available. |
| a_cached_wallet_copy_with_the_witness_we_relayed_is_served_without_asking_again | History fetches our bytes. After both explorers drop the transaction, the wallet gets the exact cached copy with no further raw request. |
| either_witness_we_relayed_for_a_txid_is_accepted | A corrected witness is relayed after 31 seconds. Both relayed copies read back byte for byte. Stripping the witness makes the lookup fail. |
| a_later_relay_cannot_push_out_the_first_witness | Two clients relay five distinct witnesses for one txid, 31 seconds apart. The first still reads back exactly in both forms. The fifth prompts a retry and the second still reads back exactly. |
| a_refused_relay_does_not_make_its_witness_ours | A busy reply, two explicit refusals and a relay deadline reached before either POST all leave only the first witness eligible for read-back. |
| a_different_witness_from_an_explorer_that_is_behind_still_counts_as_a_sighting | Two explorers at the tip miss. The lagging explorer's copy reads back before our relay and prompts a retry after we relay another witness. No source is marked bad. |
| a_relay_accepted_after_its_batch_deadline_is_still_remembered | Both explorers accept the bytes after the batch times out. Only the accepted witness reads back, and a retry shares the success without another POST. |
| a_strangers_unconfirmed_transaction_is_still_served_as_the_explorer_sent_it | The witness of someone else's unconfirmed transaction cannot be proven. The wallet receives the explorer's bytes unchanged. |
| an_rpc_broadcast_reads_back_over_electrum_from_our_own_bytes | Both explorers change the witness of an RPC broadcast. Plain and verbose Electrum reads each make one raw request across the two sources and return the original RPC bytes. |
| an_rpc_broadcast_no_explorer_shows_is_not_answered_from_our_bytes | Both explorers forget an RPC broadcast and report unknown txids as unconfirmed or missing. In either case, two misses give −5 and two transport failures prompt a retry. Plain and verbose reads return the original bytes once the explorers show the transaction. |
| an_electrum_relay_of_a_corrected_witness_is_read_back_beside_an_rpc_broadcast | After an RPC broadcast, Electrum relays a corrected witness that both explorers show. Plain and verbose Electrum reads return the correction. RPC getrawtransaction still returns the original. |
| a_line_of_many_tiny_values_is_refused_before_parsing | A ping with 149,000 tiny objects fits the byte limit but gets one -32600 complexity error. The next ping succeeds on the same connection. |
| a_line_at_the_value_limit_is_still_answered | A ping at 8,192 structural bytes succeeds. One more scalar or an enclosing batch exceeds the limit. Punctuation in strings is ignored and a refusal leaves the idle deadline unchanged. |
| a_raw_value_string_cannot_hide_an_over_limit_array | A ping with 8,193 scalars hidden in a string under an escaped private RawValue key gets a -32700 parse error. |
| a_line_exactly_at_the_cap_is_parsed | A ping padded to 1,048,576 bytes before the newline succeeds. |
| a_line_one_byte_over_the_cap_gets_one_error_then_the_close | One byte over the cap gets a single JSON-RPC error with a null ID and code -32600. The connection closes without answering the next ping. |
| an_endless_line_is_cut_off_at_the_cap_not_read_to_the_end | With no newline, the server reads at most 4 KiB past the cap and the writer sends at most 8 KiB past it. The error and close arrive before the frame timer expires. |
| the_cap_is_per_line_not_per_connection | Three 600 KiB pings succeed on one connection before an oversized line gets the error and a close. |
| an_oversized_batch_gets_the_same_single_error | An oversized batch gets one error object and the connection closes. |
| a_slow_upload_is_cut_off_at_30_seconds_with_no_reply | Records a known limit we want to fix. A broadcast still arriving 30 seconds after its first byte is dropped without a reply or relay even with steady progress every 10 seconds. It succeeds with a 29-second pause. |
| a_client_that_never_reads_cannot_hold_a_connection_open | The first 64 bytes of the size error reach the unread buffer before the original 30 seconds expire. An ordinary blocked reply returns a timeout. Both release the last slot for the peer. |

## electrum_parse_memory.rs: peak allocation per request (1)

| Test | Checks |
|---|---|
| a_request_line_cannot_cost_more_than_16_mib_to_parse | Peak live allocation rises by less than 4 MiB when refusing 149,000 small objects and less than 16 MiB when answering a 1 MiB ping with 4,094 small objects at the value limit. |

## electrum_unreadable.rs (3)

| Test | Checks |
|---|---|
| electrum_tries_the_next_source_after_an_unreadable_block | A wallet gets the mined transaction from the proven fallback block. Only the supplier of the unreadable body is banned. |
| electrum_refuses_an_unreadable_transaction_without_blame | A fresh or remembered refusal asks the wallet to retry without banning anyone. Three genuine misses still give -5. |
| electrum_skips_an_unreadable_copy_seen_while_waiting_on_another_source | A wallet waiting on a slow miss reuses the refusal another wallet received meanwhile. The source sends the unreadable transaction once. |

## src/electrum.rs: unit tests (5)

| Test | Checks |
|---|---|
| p2wpkh_scripthash_reverses_the_electrum_wire_bytes_once | Compares a fixed P2WPKH script digest with its reversed Electrum hex and rejects malformed lengths and characters |
| the_value_limit_counts_openers_and_commas | Accepts exactly 8,192 opening delimiters and commas in total and refuses one more. |
| the_value_limit_ignores_structure_inside_escaped_strings | Skips punctuation after an escaped quote and counts structure after a string ending in an escaped backslash. |
| a_full_line_never_reserves_more_than_the_cap | Reading a full line in 8,191-byte chunks plus a final 128 bytes keeps capacity at or below 1 MiB. |
| large_frame_storage_is_released_before_the_next_read | Recycling a maximum-size frame leaves at most 64 KiB of buffer capacity |

## src/node/electrum.rs: unit tests (1)

| Test | Checks |
|---|---|
| relayed_witnesses_are_bounded | The 1,025th txid evicts the oldest txid. Each txid keeps its first four distinct wtxids in order. A fifth wtxid or a repeat leaves them unchanged. |

## src/node/history.rs: unit tests (34)

| Test | Checks |
|---|---|
| status_uses_block_position_then_mempool_height_and_display_txid | A fixed digest checks two same-block positions, both mempool heights and the txid tie-break. An empty history has null status |
| two_refilled_sources_skip_a_third_with_no_spare_tokens | Two sources refill and serve both lists in one second with genesis already cached. The depleted third source receives no requests. |
| verified_cache_evicts_the_least_recently_used_transaction | A recent hit survives insertion of the 20,001st transaction while the oldest untouched entry is evicted. |
| a_missing_recent_cached_block_returns_busy_without_a_download | With five of six verified bodies cached, the lookup returns busy and both raw-block counters stay fixed. An ordinary getblock fills the gap. The cached answer survives body eviction until its TTL expires, then the cold lookup returns busy again. |
| blockchain_warnings_are_available_while_the_history_cache_is_locked | An independent thread completes a real getblockchaininfo call while the test keeps the history cache mutex locked. |
| remembered_and_verified_bytes_share_one_budget_and_evict_idle_scripts_first | Adding a verified transaction to 63 scripts’ retained output data evicts the oldest idle scripts. The subscribed script survives and the combined estimate stays within 64 MiB. |
| old_block_rescans_cannot_evict_the_six_recent_verified_bodies | A full 256 MiB of older insertions and an ordinary historical getblock leave all six recent verified bodies cached. |
| a_remembered_position_serves_mined_bytes_after_verified_tx_eviction | After decoded transactions are evicted, the remembered position retrieves the mined serialization from the verified block with zero explorer calls or new sessions. |
| isolated_session_failures_leave_ordinary_dispatch_available | Transport and HTTP 502 on the isolated session leave the ordinary caller dispatching at the same virtual instant. A 120-second rate limit still blocks dispatch. |
| removing_remembered_entries_releases_the_script_table | Dropping 1,024 entries reduces retained bytes and the per-script hash table capacity to zero. |
| ordinary_chain_following_leaves_the_block_cache_unpinned | An ordinary regtest node follows eight headers with zero block downloads and no recent-body pins. The fresh and restored worker tests cover Electrum-enabled warming. |
| a_proven_spend_outlives_a_full_pinned_budget | Pinned scripts exhaust the budget. A mined spend survives two omitting lists and six more blocks, including when an earlier credit in the same block triggers a budget refusal. |
| isolated_results_preserve_ordinary_health_and_synced | After an ordinary failure, isolated success, 404, transport and 503 replies preserve the health fields and leave the node unsynced. A rate limit changes only the shared cooldown. |
| an_isolated_retry_after_cools_the_source_no_longer_than_the_backoff_cap | Paused time: a one-hour Retry-After on a wallet's isolated circuit cools the explorer for our 10-minute cap only, and the next tip poll goes out after it |
| negative_claims_need_two_404s_and_no_conflicting_answer | With a cooling explorer, a single 404 is insufficient, two 404s suffice, and a malformed answer prevents a unanimous miss. |
| reloading_a_mined_prevout_cannot_replace_its_block_witness | After decoded-cache eviction another script loads altered prevout bytes. With both status endpoints missing, transaction.get returns the block witness from cache and then from a single download. |
| a_position_learned_during_transaction_get_selects_the_block_witness | A history lookup proves the position while transaction.get waits for status. The caller receives the mined witness. |
| large_cached_merkle_branches_require_admission_and_a_blocking_thread | A 1,001-transaction block returns busy when both permits are held. With a permit available, the branch waits for the blocking thread and verifies at position 1,000. |
| cached_mined_transactions_need_admission_and_decode_off_the_async_workers | Reading a confirmed transaction out of a cached block takes an Electrum admission permit (busy when both are taken) and decodes the block on the blocking pool, so wallets can't occupy the async workers LND's RPCs need |
| below_base_omission_age_survives_decoded_eviction | Evicting all decoded transactions between two below-checkpoint proofs preserves the ten-minute omission warning. |
| warmer_registering_between_install_and_ready_pins_six_blocks | The warmer registers with a chain installed before readiness. All six current bodies are pinned after readiness without a tip change. |
| wallet_outpoints_follow_replacements_retention_and_eviction | Remembering the same credit twice counts its outpoints once. Removing it clears the scan mark. Removal and idle eviction both release the index entries and their byte charge. |
| a_refused_credit_invalidates_the_scan_mark | A full history budget refuses a new credit with busy, leaves no indexed outputs and clears the script’s scan mark. |
| an_unreadable_cached_body_prevents_fast_answers_without_blame | An unreadable cached tip makes all three lookups return busy with no new alarm or block download. |
| a_sample_proving_a_missing_old_credit_raises_a_critical_alarm | Both lists omitted an older payment from the baseline. Proving it on the next sample restores the coin, raises a critical `history-scan-missed` alarm and clears the baseline. |
| a_tip_change_during_the_shared_poll_cannot_publish_a_stale_scan | While the shared poll waits, a new block arrives. The interrupted lookup fails and leaves no result or scan mark for the stale tip. |
| a_poll_timeout_releases_the_gate_and_keeps_the_scan | With one of two voters stalled, the gate opens after 20 seconds or the caller’s shorter five-second wait. The pass reports the confirmed payment without publishing a pool. |
| a_dropped_poll_retries_the_scan_without_polling_twice | Cancelling a pass in flight leaves the local scan retryable. Both explorers receive only one ID request and no pool is published. |
| idle_histories_cannot_wipe_subscribed_fast_answers | A sample and 99 other subscriptions refresh for three requests per explorer even with 4,901 idle histories. |
| pending_arrivals_and_departures_are_reported_by_the_pass | Quiet blocks report the paid script when a vouched pending transaction appears and when it disappears. |
| the_mempool_round_refuses_mainnet | With a ready generated regtest chain and a pinned script, changing the network setting to Bitcoin prevents all timer requests. |
| a_tip_change_during_a_timer_round_discards_the_result | A fork during a pending byte read releases the shared gate without publishing an old pool or caching the returned transaction. |
| an_idle_script_cannot_rewind_using_a_different_forks_ring | After a seven-block reorg only one script refreshes. The idle script loses its mark and looks up its history in full on the next block. |
| one_pass_indexes_a_thousand_credits_within_the_history_budget | One transaction pays 1,000 pinned scripts. The pass reports all of them, indexes 1,000 outpoints and keeps verified and remembered bytes within 64 MiB. |

## src/zmq/tests.rs: publisher and RPC (21)

| Test | Checks |
|---|---|
| zmq_rpc_lists_only_enabled_topics | Calls the JSON-RPC method with neither, either and both topics configured and checks the type, TCP address and high-water mark. |
| zmq_full_queue_does_not_stall_chain_or_broadcast | Leaves a one-entry queue undrained. Three blocks connect and a broadcast succeeds while only the first block fits. |
| zmq_wire_follows_connections_reorgs_and_first_acceptance | A real subscriber on a shared endpoint checks all three frames, independent counters, one announcement for two broadcasts, every block transaction (sent before its block, like bitcoind) and the connected branch after a fork wins. |
| zmq_a_long_catch_up_announces_only_the_newest_blocks_ending_at_the_tip | 40 new blocks in one poll: only the newest 16 are announced, in order, ending at the tip. |
| zmq_tampered_body_emits_neither_topic | Two fake sources alter a block. The next queued transaction reaches the subscriber at sequence zero, with no intervening block or transaction. |
| zmq_separate_endpoints_work_without_a_subscriber | Binds two loopback PUB sockets (one publishing only rawblock, the other only rawtx) with no subscriber, advances the chain and accepts a broadcast. |
| zmq_stalled_peer_hits_message_cap_and_recovers_with_a_gap | Holds a writer while its subscriber stops reading. Inspects all 1,000 outstanding messages including the in-flight write, checks the healthy subscriber's full stream, and verifies the stalled subscriber's FIFO and sequence gap. |
| zmq_stalled_peer_hits_byte_cap_and_recovers_with_a_gap | Fills exactly 64 MiB including frame headers and the in-flight write, then checks both streams as in the message-cap test. |
| zmq_refuses_malformed_greeting_and_wrong_socket_type | Closes invalid signature, version, NULL mechanism, role and filler, and rejects READY with the wrong or missing socket type. |
| zmq_refuses_oversized_frames_and_subscription_tables | Rejects a 257-byte prefix in both formats, an oversized READY before reading the body, and a 65th subscription. |
| zmq_peer_cap_includes_handshakes_and_releases_on_disconnect | Refuses a 17th connection while the 16th is still handshaking, frees a stalled peer's slot and accounting on disconnect, and closes the remaining streams on publisher shutdown. |
| zmq_full_endpoint_is_logged_once_a_minute | With all 16 slots held, two new connections are refused and the log gets one warning naming the endpoint and the 16-connection limit. A full rawtx-only endpoint warns about transactions, not blocks. With the interval shortened to 2 seconds, a refusal after it passes is logged again, so an endpoint that stays full doesn't go quiet. |
| zmq_peers_that_want_nothing_or_stop_reading_lose_their_slot | With short test timeouts: peers subscribed to nothing, to an unpublished topic, or cancelled are closed; subscribe-all and rawblock peers stay and get the block. A peer that stops reading is closed once a write is stuck, and the others keep getting blocks. |
| zmq_separate_endpoints_keep_only_peers_of_their_own_topic | With separate endpoints, a rawtx subscriber on the rawblock endpoint and a rawblock subscriber on the rawtx endpoint are closed (they would never be sent anything); a prefix of the endpoint's own topic stays and gets its notification. |
| zmq_connections_use_tcp_keepalive | A subscriber connected through `PubSocket::bind` is held on a socket with TCP keepalive on, so one whose host vanishes without closing the connection is eventually dropped and its slot freed (Unix only). |
| zmq_subscription_commands_and_legacy_cancels_match_prefixes | Exercises ZMTP 3.0 subscribe and unsubscribe, ZMTP 3.1 SUBSCRIBE and CANCEL, prefix matching, XSUB and PING/PONG. |
| zmq_sixteen_max_weight_blocks_fit_a_stalled_peers_queue_with_framing | Sixteen serialized blocks plus the three frame headers, topic and sequence fit the byte cap. The 17th drops and the next message shows one gap. |
| zmq_a_sixteen_block_catch_up_of_max_weight_blocks_reaches_a_stalled_subscriber_whole | After one node poll, the fast subscriber reads each of the 16 blocks under its own deadline. The stalled subscriber then receives all 16 in order. Reusing spends tests transport and cache behavior only. |
| zmq_rawtx_carries_a_max_weight_unknown_version_broadcast_byte_for_byte | A repeated RPC broadcast is passed on to the subscriber once, with every byte intact and sequence zero. |
| zmq_a_shared_endpoint_catch_up_of_big_blocks_gaps_but_never_stalls | With both topics on one endpoint the stalled peer misses 8 blocks and 73 transactions in this fixture. The chain reaches the tip and both sequences resume with whole messages. |
| zmq_a_single_block_of_small_transactions_fills_a_shared_peers_message_queue | A block with 1,001 transactions reaches the message cap. The stalled peer misses one transaction and the block, then receives both topics again. |

## json_limits.rs: hostile JSON from the network (1)

| Test | Checks |
|---|---|
| a_raw_value_nesting_bomb_on_the_electrum_port_is_refused | A server.ping between 512 KiB and 1 MiB with RUSTSEC-2026-0650 nesting hidden in "$serde_json::private::RawValue" strings gets the -32700 parse error with a null ID. A new connection still gets server.version. |

**Total: 943 tests** (`cargo test --locked`), plus 1 in the browser build (`cargo test --locked --lib --no-default-features`).
