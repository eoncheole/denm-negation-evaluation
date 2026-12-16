package artery.application.den;

simple NegationDenmAttackUseCase like UseCase
{
    @class(den::NegationDenmAttackUseCase);
    int targetCauseCode = default(94);
    double referenceTimeOffset @unit(s) = default(0s);
    double relevanceDistance @unit(m) = default(500m);
    double attackInterval @unit(s) = default(0.1s);





    bool attackEnabled = default(true);







    bool oneShot = default(false);
    double oneShotStartTime @unit(s) = default(45s);


    double observedClearanceTime @unit(s) = default(0s);





    double startTime @unit(s) = default(0s);










    bool persistenceAttack = default(false);








    bool refTimeFreezeAttack = default(false);
    double bumpDuration @unit(s) = default(1s);
    double freezeSilence @unit(s) = default(11s);
}
