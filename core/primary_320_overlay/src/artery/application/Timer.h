#ifndef ARTERY_TIMER_H_EQBBXFD0
#define ARTERY_TIMER_H_EQBBXFD0

#include <omnetpp/simtime.h>
#include <vanetza/common/clock.hpp>
#include <cstdint>
#include <string>

namespace artery
{







class Timer
{
	public:




		void setTimebase(const std::string& datetime);





		vanetza::Clock::time_point getCurrentTime() const;






		vanetza::Clock::time_point getTimeFor(omnetpp::SimTime simtime) const;






		omnetpp::SimTime getTimeFor(vanetza::Clock::time_point) const;






		vanetza::Clock::time_point reconstructMilliseconds(uint16_t ms) const;

	private:
		vanetza::Clock::time_point mTimebase;
};

uint64_t countTaiMilliseconds(vanetza::Clock::time_point);

}

#endif
