package artery.application;







simple NegationObserver
{
    parameters:
        @class(NegationObserver);
        string victimId = default("victim");
        string attackerId = default("attacker");
        string camAttackerId = default("camattacker");
        double relevanceDistance @unit(m) = default(500m);







        double sensorWitnessRadius @unit(m) = default(50m);




        string witnessExcludeId = default("honestnegator");





        double eventFreezeTime @unit(s) = default(0s);






        double measureStartTime @unit(s) = default(0s);
        double sampleInterval @unit(s) = default(0.1s);
	bool routeLog = default(false);
        string routeLogFile = default("routes.csv");
        bool harmLog = default(false);
	string harmLogFile = default("harmlog.csv");
}
