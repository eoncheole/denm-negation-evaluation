/*
 * Artery V2X Simulation Framework
 * Copyright 2016-2017 Raphael Riebl
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#include "artery/application/den/Memory.h"
#include <vanetza/asn1/its/Termination.h>
#include "artery/application/Timer.h"
#include <omnetpp/csimulation.h>
#include <omnetpp/clog.h>
#include <algorithm>

using omnetpp::SimTime;

namespace artery
{
namespace den
{

ActionID::ActionID(const ActionID_t& asn1) :
    station_id(asn1.originatingStationID),
    sequence_number(asn1.sequenceNumber)
{
}

bool operator<(const ActionID& lhs, const ActionID& rhs)
{
    if (lhs.station_id == rhs.station_id) {
        return lhs.sequence_number < rhs.sequence_number;
    } else {
        return lhs.station_id < rhs.station_id;
    }
}

bool operator==(const ActionID& lhs, const ActionID& rhs)
{
    return lhs.station_id == rhs.station_id && lhs.sequence_number == rhs.sequence_number;
}

bool operator<(const INTEGER_t& lhs, const INTEGER_t& rhs)
{

    long lhs_value = 0, rhs_value = 0;
    if (asn_INTEGER2long(&lhs, &lhs_value) != 0) {
        throw std::range_error("lhs value cannot be converted to long");
    }
    if (asn_INTEGER2long(&rhs, &rhs_value) != 0) {
        throw std::range_error("rhs value cannot be converted to long");
    }

    return lhs_value < rhs_value;
}

Reception::Reception(const DenmObject& object) :
    timestamp(omnetpp::simTime()),
    message(object.shared_ptr()),
    last_original(omnetpp::simTime())
{
}

vanetza::Clock::time_point Reception::expiry() const
{
    unsigned long detectionTimeRaw = 0;
    const ManagementContainer_t& denmManagement = (*message)->denm.management;
    if (asn_INTEGER2ulong(&denmManagement.detectionTime, &detectionTimeRaw) != 0) {
        throw std::range_error("DENM detectionTime cannot be converted to unsigned long");
    }
    vanetza::Clock::time_point detectionTime { std::chrono::milliseconds(detectionTimeRaw) };

    vanetza::Clock::duration validityDuration = std::chrono::seconds(600);
    if (denmManagement.validityDuration) {
        validityDuration = std::chrono::seconds(
            *denmManagement.validityDuration /
            ValidityDuration_oneSecondAfterDetection);
    }

    return detectionTime + validityDuration;
}

ActionID Reception::action_id() const
{
    return ActionID((*message)->denm.management.actionID);
}

CauseCode Reception::cause_code() const
{
    const SituationContainer* situation = (*message)->denm.situation;
    if (situation) {
        return convert(situation->eventType.causeCode);
    } else {
        return static_cast<CauseCode>(0);
    }
}

Memory::Memory(const Timer& timer) :
    m_timer(timer)
{
}

ReceptionResult Memory::received(const DenmObject& denm)
{
    if (corrected()) { return receivedV231(denm); }
    ActionID action_id { denm.asn1()->denm.management.actionID };
    const ManagementContainer_t& received = denm.asn1()->denm.management;
    const bool hasTermination = (received.termination != nullptr);



    const long sender = denm.asn1()->header.stationID;
    const bool signer_is_originator = (sender == static_cast<long>(action_id.station_id));

    auto& idx_action_id = m_container.get<by_action_id>();
    auto found = idx_action_id.find(action_id);

    if (found == idx_action_id.end()) {
        if (hasTermination) {
            return ReceptionResult::Ignored;
        }
        m_container.insert(den::Reception {denm});
        return ReceptionResult::Inserted;
    } else {
        const ManagementContainer_t& stored = (*found->message)->denm.management;





        if (m_receiver_model != ReceiverModel::Delete) {
            const bool ref_older = received.referenceTime < stored.referenceTime;
            const bool ref_newer = stored.referenceTime < received.referenceTime;
            const bool det_older = received.detectionTime < stored.detectionTime;
            const bool det_newer = stored.detectionTime < received.detectionTime;
            const bool stale = (m_receiver_model == ReceiverModel::Text)
                ? (ref_older || det_older)
                : (ref_older && det_older);

            if (stale) {
                if (m_liveness_check && !hasTermination) {
                    if (m_liveness_refresh_cb) {
                        m_liveness_refresh_cb(omnetpp::simTime() - found->last_original, signer_is_originator);
                    }
                    idx_action_id.modify(found, [](Reception& r) {
                        r.last_original = omnetpp::simTime();
                        r.termination_pending = false;
                    });
                }
                return ReceptionResult::Discarded;
            }

            if (hasTermination) {
                const bool forged = !signer_is_originator;
                if (forged && m_reject_forged_termination) {
                    return ReceptionResult::RejectedForged;
                }
                if (m_liveness_check && !(m_liveness_exempt_originator && signer_is_originator)) {
                    const SimTime since_original = omnetpp::simTime() - found->last_original;
                    if (since_original < m_liveness_threshold) {
                        idx_action_id.modify(found, [forged](Reception& r) {
                            r.termination_pending = true;
                            r.termination_forged = forged;
                        });
                        return forged ? ReceptionResult::DeferredForged
                                      : ReceptionResult::DeferredGenuine;
                    }
                }
                const bool is_cancellation = received.termination &&
                    (*received.termination == Termination_isCancellation);
                idx_action_id.modify(found, [is_cancellation](Reception& r) {
                    r.state = is_cancellation ? DenmState::Cancelled : DenmState::Negated;
                    r.termination_pending = false;
                });

                return forged ? ReceptionResult::ErasedForged
                              : ReceptionResult::ErasedGenuine;
            }

            if (ref_newer || det_newer) {

                if (m_liveness_refresh_cb) {
                    m_liveness_refresh_cb(omnetpp::simTime() - found->last_original, signer_is_originator);
                }
                idx_action_id.replace(found, den::Reception {denm});
                return ReceptionResult::Updated;
            }


            if (m_liveness_refresh_cb) {
                m_liveness_refresh_cb(omnetpp::simTime() - found->last_original, signer_is_originator);
            }
            idx_action_id.modify(found, [](Reception& r) {
                r.last_original = omnetpp::simTime();
                r.termination_pending = false;
            });
            return ReceptionResult::Ignored;
        }
        if (received.referenceTime < stored.referenceTime) {








            if (m_liveness_check && !hasTermination) {
                if (m_liveness_refresh_cb) {
                    m_liveness_refresh_cb(omnetpp::simTime() - found->last_original, signer_is_originator);
                }
                idx_action_id.modify(found, [](Reception& r) {
                    r.last_original = omnetpp::simTime();




                    r.termination_pending = false;
                });
            }
            return ReceptionResult::Discarded;
        }

        if (hasTermination) {




            EV_STATICCONTEXT
            const bool forged = !signer_is_originator;



            if (forged && m_reject_forged_termination) {
                EV_INFO << "[Memory] DENM actionID=" << action_id.station_id << ":"
                        << action_id.sequence_number
                        << " termination from sender=" << sender
                        << "  <== REJECTED by originator-only-termination defense (event kept)\n";
                return ReceptionResult::RejectedForged;
            }











            if (m_liveness_check && !(m_liveness_exempt_originator && signer_is_originator)) {
                const SimTime since_original = omnetpp::simTime() - found->last_original;
                if (since_original < m_liveness_threshold) {
                    idx_action_id.modify(found, [forged](Reception& r) {
                        r.termination_pending = true;
                        r.termination_forged = forged;
                    });
                    EV_INFO << "[Memory] DENM actionID=" << action_id.station_id << ":"
                            << action_id.sequence_number
                            << " termination from sender=" << sender
                            << " HELD by liveness check (original last seen "
                            << since_original << "s ago < " << m_liveness_threshold
                            << "s; event kept)\n";
                    return forged ? ReceptionResult::DeferredForged
                                  : ReceptionResult::DeferredGenuine;
                }

            }

            EV_INFO << "[Memory] DENM actionID=" << action_id.station_id << ":"
                    << action_id.sequence_number
                    << " ERASED by termination from sender=" << sender
                    << (forged ? "  <== FORGED (sender != originator: originator's event suppressed)"
                               : "  (genuine termination by originator)")
                    << "\n";
            idx_action_id.erase(found);
            return forged ? ReceptionResult::ErasedForged : ReceptionResult::ErasedGenuine;
        } else if (stored.referenceTime < received.referenceTime) {


            if (m_liveness_refresh_cb) {
                m_liveness_refresh_cb(omnetpp::simTime() - found->last_original, signer_is_originator);
            }
            idx_action_id.replace(found, den::Reception {denm});
            return ReceptionResult::Updated;
        }





        if (m_liveness_refresh_cb) {
            m_liveness_refresh_cb(omnetpp::simTime() - found->last_original, signer_is_originator);
        }
        idx_action_id.modify(found, [](Reception& r) {
            r.last_original = omnetpp::simTime();




            r.termination_pending = false;
        });
        return ReceptionResult::Ignored;
    }
}


namespace {
DenmState receivedState(const ManagementContainer_t& m)
{
    return !m.termination ? DenmState::Active :
        (*m.termination == Termination_isCancellation ? DenmState::Cancelled : DenmState::Negated);
}
}

bool Memory::expired(const DenmObject& obj) const { return Reception(obj).expiry() < m_timer.getCurrentTime(); }

const Reception* Memory::find(const ActionID& id) const
{
    const auto& index = m_container.get<by_action_id>();
    const auto it = index.find(id);
    return it == index.end() ? nullptr : &*it;
}

std::vector<Reception> Memory::takeExpired()
{
    std::vector<Reception> expired;
    expired.swap(m_expired);
    return expired;
}

ReceptionResult Memory::receivedV231(const DenmObject& denm)
{


    Reception incoming {denm};
    drop();
    if (incoming.expiry() < m_timer.getCurrentTime()) { return ReceptionResult::Discarded; }
    const auto& received = denm.asn1()->denm.management;
    incoming.state = receivedState(received);
    auto& index = m_container.get<by_action_id>();
    auto found = index.find(incoming.action_id());
    if (found == index.end()) {
        if (received.termination) { return ReceptionResult::Discarded; }
        index.insert(incoming);
        return ReceptionResult::Inserted;
    }

    const auto& stored = (*found->message)->denm.management;
    const bool refOlder = received.referenceTime < stored.referenceTime;
    const bool detOlder = received.detectionTime < stored.detectionTime;
    const bool stale = m_receiver_model == ReceiverModel::TextV231 ?
        (refOlder || detOlder) : (refOlder && detOlder);
    if (stale) { return ReceptionResult::Discarded; }
    const bool equalTimes = !refOlder && !(stored.referenceTime < received.referenceTime) &&
        !detOlder && !(stored.detectionTime < received.detectionTime);
    const bool repeated = equalTimes && incoming.state == found->state;
    const bool sameSender = denm.asn1()->header.stationID == received.actionID.originatingStationID;

    if (incoming.state == DenmState::Active) {



        if (!refOlder && !detOlder) {
            if (m_liveness_refresh_cb) {
                m_liveness_refresh_cb(omnetpp::simTime() - found->last_original, sameSender);
            }
            if (repeated) {
                index.modify(found, [](Reception& r) {
                    r.last_original = omnetpp::simTime();
                    r.pending_message.reset();
                    r.termination_pending = false;
                });
            }
        } else {
            incoming.last_original = found->last_original;
        }
        if (repeated) { return ReceptionResult::Ignored; }


        index.replace(found, incoming);
        return ReceptionResult::Updated;
    }
    if (repeated) { return ReceptionResult::Ignored; }



    const bool thirdPartyNegation = incoming.state == DenmState::Negated && !sameSender;
    if (m_liveness_check && thirdPartyNegation && found->state == DenmState::Active &&
        omnetpp::simTime() - found->last_original < m_liveness_threshold) {
        if (found->pending_message) {
            const auto& pending = (*found->pending_message)->denm.management;


            if (received.referenceTime < pending.referenceTime || received.detectionTime < pending.detectionTime ||
                (!(pending.referenceTime < received.referenceTime) && !(pending.detectionTime < received.detectionTime))) {
                return ReceptionResult::Ignored;
            }
        }
        index.modify(found, [&denm](Reception& r) {
            r.pending_message = denm.shared_ptr();
            r.pending_since = omnetpp::simTime();
            r.termination_pending = true;
            r.termination_forged = true;
        });
        return ReceptionResult::DeferredForged;
    }
    incoming.last_original = found->last_original;
    index.replace(found, incoming);
    return sameSender ? ReceptionResult::ErasedGenuine : ReceptionResult::ErasedForged;
}

std::vector<Memory::MaturedTermination> Memory::evaluatePendingV231()
{
    drop();
    std::vector<MaturedTermination> matured;
    if (!m_liveness_check) { return matured; }
    auto& index = m_container.get<by_action_id>();
    for (auto it = index.begin(); it != index.end(); ++it) {
        if (!it->pending_message) { continue; }
        Reception candidate {DenmObject(it->pending_message)};
        const auto& pending = (*candidate.message)->denm.management;
        const auto& stored = (*it->message)->denm.management;
        if (candidate.expiry() < m_timer.getCurrentTime() || it->state != DenmState::Active ||
            pending.referenceTime < stored.referenceTime || pending.detectionTime < stored.detectionTime) {
            index.modify(it, [](Reception& r) { r.pending_message.reset(); r.termination_pending = false; });
        } else if (omnetpp::simTime() - it->last_original >= m_liveness_threshold) {
            candidate.state = receivedState(pending);
            candidate.last_original = it->last_original;
            matured.push_back(MaturedTermination {it->action_id(), true, candidate.message});
            index.replace(it, candidate);
        }
    }
    return matured;
}

void Memory::drop()
{
    auto& idx_expiry = m_container.get<by_expiry>();
    auto first_not_less = idx_expiry.lower_bound(m_timer.getCurrentTime());
    if (corrected()) {
        m_expired.insert(m_expired.end(), idx_expiry.begin(), first_not_less);
    }
    idx_expiry.erase(idx_expiry.begin(), first_not_less);
    if (corrected()) {
        auto& index = m_container.get<by_action_id>();
        for (auto it = index.begin(); it != index.end(); ++it) {
            if (it->pending_message && expired(DenmObject(it->pending_message))) {
                index.modify(it, [](Reception& r) { r.pending_message.reset(); r.termination_pending = false; });
            }
        }
    }
}

std::vector<Memory::MaturedTermination> Memory::evaluatePendingTerminations()
{
    if (corrected()) { return evaluatePendingV231(); }
    std::vector<MaturedTermination> matured;
    if (!m_liveness_check) {
        return matured;
    }

    const SimTime now = omnetpp::simTime();
    auto& idx_action_id = m_container.get<by_action_id>();
    for (auto it = idx_action_id.begin(); it != idx_action_id.end(); ) {
        if (it->termination_pending && (now - it->last_original) >= m_liveness_threshold) {


            matured.push_back(MaturedTermination { it->action_id(), it->termination_forged });
            EV_STATICCONTEXT
            EV_INFO << "[Memory] DENM actionID=" << it->action_id().station_id << ":"
                    << it->action_id().sequence_number
                    << " held termination MATURED (original silent >= "
                    << m_liveness_threshold << "s); event erased\n";
            if (m_receiver_model == ReceiverModel::Delete) {
                it = idx_action_id.erase(it);
            } else {
                const bool forged = it->termination_forged;
                idx_action_id.modify(it, [forged](Reception& r) {
                    r.state = forged ? DenmState::Negated : DenmState::Cancelled;
                    r.termination_pending = false;
                });
                ++it;
            }
        } else {
            ++it;
        }
    }
    return matured;
}

std::size_t Memory::pendingTerminations() const
{
    return std::count_if(m_container.begin(), m_container.end(),
        [](const Reception& r) { return r.termination_pending; });
}

unsigned Memory::count(CauseCode cause_code) const
{
    auto& idx_cause_code = m_container.get<by_cause_code>();
    if (corrected()) {
        const auto range = idx_cause_code.equal_range(cause_code);
        return std::count_if(range.first, range.second, [this](const Reception& r) {
            return r.state == DenmState::Active && r.expiry() >= m_timer.getCurrentTime();
        });
    }
    return idx_cause_code.count(cause_code);
}

auto Memory::messages(CauseCode cause_code) const
    -> boost::iterator_range<cause_code_iterator>
{
    auto& idx_cause_code = m_container.get<by_cause_code>();
    auto equal_cause_code = idx_cause_code.equal_range(cause_code);
    return boost::make_iterator_range(equal_cause_code);
}

}
}
