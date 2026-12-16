add_executable(denm_receiver_test
    receiver_test.cc
    ../../src/artery/application/den/Memory.cc
    ../../src/artery/application/den/Receiver.cc
    ../../src/artery/application/DenmObject.cc
    ../../src/artery/application/Timer.cc
    ../../src/artery/networking/DenmTestCertificateProvider.cc)
target_include_directories(denm_receiver_test PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(denm_receiver_test PRIVATE OmnetPP::envir OmnetPP::sim OmnetPP::common Vanetza::vanetza ${Boost_LIBRARIES})
add_test(NAME denm_receiver_v231 COMMAND denm_receiver_test)

add_library(denm_integration_probe SHARED integration_probe.cc)
target_link_libraries(denm_integration_probe PRIVATE core)

add_executable(denm_trace_replay trace_replay.cc
    ../../src/artery/application/den/Memory.cc
    ../../src/artery/application/den/Receiver.cc
    ../../src/artery/application/DenmObject.cc
    ../../src/artery/application/Timer.cc)
target_include_directories(denm_trace_replay PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(denm_trace_replay PRIVATE OmnetPP::envir OmnetPP::sim OmnetPP::common Vanetza::vanetza ${Boost_LIBRARIES})
