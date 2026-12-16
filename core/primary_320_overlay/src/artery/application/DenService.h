/*
 * Artery V2X Simulation Framework
 * Copyright 2016-2018 Raphael Riebl, Christina Obermaier
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#ifndef ARTERY_DENSERVICE_H_
#define ARTERY_DENSERVICE_H_

#include "artery/application/den/Memory.h"
#include "artery/application/den/UseCase.h"
#include "artery/application/ItsG5BaseService.h"
#include "artery/application/LocalDynamicMap.h"
#include "artery/utility/Geometry.h"
#include <string>
#include <fstream>
#include <vanetza/asn1/denm.hpp>
#include <vanetza/btp/data_indication.hpp>
#include <vanetza/btp/data_request.hpp>
#include <cstdint>
#include <list>
#include <map>
#include <memory>
#include <utility>

namespace artery
{

class Timer;

class DenService : public ItsG5BaseService
{
    public:
        DenService();
        void initialize() override;
        void finish() override;
        void receiveSignal(omnetpp::cComponent*, omnetpp::simsignal_t, omnetpp::cObject*, omnetpp::cObject*) override;
        void indicate(const vanetza::btp::DataIndication&, std::unique_ptr<vanetza::UpPacket>) override;
        void trigger() override;

        using ItsG5BaseService::getFacilities;
        const Timer* getTimer() const;
        std::shared_ptr<const artery::den::Memory> getMemory() const;

        ActionID_t requestActionID();
        void sendDenm(vanetza::asn1::Denm&&, vanetza::btp::DataRequestB&);




        uint32_t egoStationId();
        std::string egoTraciId();
        Position egoPosition();
        bool awareViaDenm(uint32_t victimStationId) const;
        bool awareViaCam(uint32_t victimStationId) const;

    private:
        void notifyAccepted(const DenmObject&);
        void audit(const char*, const DenmObject&);
        std::ofstream mReceptionAudit;
        std::map<uint32_t, bool> mAuditWarnings;
        void notifyExpired();
        bool mRequireDenmSecurity = true;
        long mAcceptedEvents = 0;
        long mSecurityRejected = 0;
        void fillRequest(vanetza::btp::DataRequestB&);
        void initUseCases();
        void accumulateAwareness(omnetpp::SimTime t);
        void sampleAwarenessState();
        void closeGenuineHold(const std::pair<uint32_t, uint16_t>& key);

        const Timer* mTimer;
        uint16_t mSequenceNumber;
        std::shared_ptr<artery::den::Memory> mMemory;
        std::list<artery::den::UseCase*> mUseCases;





        std::map<std::pair<uint32_t, uint16_t>, omnetpp::SimTime> mForgedErasePending;


        std::map<std::pair<uint32_t, uint16_t>, omnetpp::SimTime> mLastOriginalRx;
        long mForgedErasures = 0;
        long mGenuineTerminations = 0;
        long mForgedNegationReceived = 0;
        long mForgedNegationRejected = 0;
        long mForgedNegationDeferred = 0;
        long mGenuineTerminationDeferred = 0;
        long mTerminationMaturedForged = 0;
        long mTerminationMaturedGenuine = 0;
        long mLivenessRefreshForged = 0;






        std::map<std::pair<uint32_t, uint16_t>, omnetpp::SimTime> mGenuineHoldStart;
        long mGenuineHoldClosed = 0;
        double mGenuineHoldTotal = 0.0;
        double mGenuineHoldMax = 0.0;
        long mForgedRefTimeBump = 0;
        long mGenuineRepeatDiscarded = 0;
        std::size_t mDenmStorePeakEntries = 0;
        long mInfoGapCount = 0;
        omnetpp::SimTime mInfoGapTotal;
        omnetpp::SimTime mInfoGapMax;
        bool mVictimDenmEverReceived = false;



        const LocalDynamicMap* mLocalDynamicMap = nullptr;
        bool mVictimKnown = false;
        uint32_t mVictimStationId = 0;
        omnetpp::SimTime mLastSampleTime = -1;


        bool mPrevCamAware = false;
        bool mPrevDenmAware = false;
        double mPrevSpeed = 0.0;
        omnetpp::SimTime mExposedTime;
        omnetpp::SimTime mCamAwareTime;
        omnetpp::SimTime mDenmAwareTime;
        omnetpp::SimTime mBlindTime;
        bool mEverCamAwareOfVictim = false;

        double mBlindSpeedSum = 0.0;
        double mMaxBlindSpeed = 0.0;
};

}

#endif
