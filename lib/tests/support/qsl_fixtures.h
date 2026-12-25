// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared known-answer qsl_v1 fixtures for the library, node, and client test
// suites.  The ids and canonical bytes are computed independently of the
// code under test, so tests that compare against them are not tautologies.

#ifndef DQVN_TEST_QSL_FIXTURES_H
#define DQVN_TEST_QSL_FIXTURES_H

#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

namespace dqvn_test
{

inline int64_t
qsl_fixture_updated_at()
{
    return 1796918050;
}

inline const std::string&
qsl_fixture_signer_id1()
{
    static const std::string id = "N_examplenode1";
    return id;
}

inline const std::string&
qsl_fixture_signer_id2()
{
    static const std::string id = "N_examplenode2";
    return id;
}

inline const std::string&
qsl_fixture_fingerprint1()
{
    static const std::string fp = "7iM4ut3F2vNS12QoiqJRRfAZsW6s6TI1jxLCINoOha6";
    return fp;
}

inline const std::string&
qsl_fixture_fingerprint2()
{
    static const std::string fp = "GKRmo4npSz0ZnJu5BV6_E8UWWlC0iMP-K8wlPAAzObm";
    return fp;
}

inline nlohmann::json
qsl_fixture_signer1()
{
    return nlohmann::json{
        {"id", qsl_fixture_signer_id1()},
        {"signature", "c2lnbmF0dXJlMQ"},
        {"publicKeyFingerprint", qsl_fixture_fingerprint1()}
    };
}

inline nlohmann::json
qsl_fixture_signer2()
{
    return nlohmann::json{
        {"id", qsl_fixture_signer_id2()},
        {"signature", "c2lnbmF0dXJlMg"},
        {"publicKeyFingerprint", qsl_fixture_fingerprint2()}
    };
}

inline const std::string&
qsl_fixture_same_band_id()
{
    static const std::string id = "MJbBhLLY9WxzzLPlOrZ6tIrE3whaZGzMT0farYv7Rto";
    return id;
}

inline const std::string&
qsl_fixture_same_band_id_hex()
{
    static const std::string id =
        "3096c184b2d8f56c73ccb3e53ab67ab48ac4df085a646ccc4f47daad8bfb46da";
    return id;
}

inline const std::string&
qsl_fixture_same_band_canonical()
{
    static const std::string canonical =
        "{\"call1\":{\"awards\":{\"dxccName\":\"United States of America\","
        "\"dxccNum\":291,\"usState\":\"CT\"},\"band\":\"80m\","
        "\"callsign\":\"K1ABC\",\"mode\":\"SSB\",\"revision\":0},"
        "\"call2\":{\"awards\":{\"grid6\":\"FN23tq\",\"usState\":\"NY\"},"
        "\"band\":\"80m\",\"callsign\":\"W2DEF\",\"mode\":\"SSB\","
        "\"revision\":0},\"qsoDateUtc\":\"2026-04-10\"}";
    return canonical;
}

inline nlohmann::json
qsl_fixture_same_band_qsl()
{
    return nlohmann::json{
        {"qsoDateUtc", "2026-04-10"},
        {"call1", {
            {"callsign", "K1ABC"},
            {"band", "80m"},
            {"mode", "SSB"},
            {"revision", 0},
            {"awards", {
                {"dxccName", "United States of America"},
                {"dxccNum", 291},
                {"usState", "CT"}
            }}
        }},
        {"call2", {
            {"callsign", "W2DEF"},
            {"band", "80m"},
            {"mode", "SSB"},
            {"revision", 0},
            {"awards", {
                {"usState", "NY"},
                {"grid6", "FN23tq"}
            }}
        }}
    };
}

inline nlohmann::json
qsl_fixture_same_band_payload()
{
    return nlohmann::json{
        {"id", qsl_fixture_same_band_id()},
        {"qsl", qsl_fixture_same_band_qsl()},
        {"signedBy", nlohmann::json::array({qsl_fixture_signer1()})},
        {"updatedAt", qsl_fixture_updated_at()}
    };
}

inline nlohmann::json
qsl_fixture_cross_band_payload()
{
    return nlohmann::json{
        {"id", "JbqICwbPFM3bHFyjSW3t5lJbol-1nVcFAgQzkJI7vCs"},
        {"qsl", {
            {"qsoDateUtc", "2026-04-10"},
            {"crossBand", true},
            {"call1", {
                {"callsign", "K1ABC"},
                {"band", "2m"},
                {"mode", "SSB"},
                {"revision", 0},
                {"awards", {{"usState", "CT"}}}
            }},
            {"call2", {
                {"callsign", "W2DEF"},
                {"band", "70cm"},
                {"mode", "SSB"},
                {"revision", 0},
                {"awards", {{"usState", "NY"}}}
            }}
        }},
        {"signedBy", nlohmann::json::array({qsl_fixture_signer1()})},
        {"updatedAt", qsl_fixture_updated_at()}
    };
}

inline nlohmann::json
qsl_fixture_cross_mode_payload()
{
    return nlohmann::json{
        {"id", "tuneuHuUi3ojY_YVgeSM4afNHSdjXWxklLeNS5vOU7s"},
        {"qsl", {
            {"qsoDateUtc", "2026-04-10"},
            {"crossMode", true},
            {"call1", {
                {"callsign", "K1ABC"},
                {"band", "2m"},
                {"mode", "CW"},
                {"revision", 0},
                {"awards", {{"usState", "CT"}}}
            }},
            {"call2", {
                {"callsign", "K4XYZ"},
                {"band", "2m"},
                {"mode", "SSB"},
                {"revision", 0},
                {"awards", {{"usState", "VA"}}}
            }}
        }},
        {"signedBy", nlohmann::json::array({qsl_fixture_signer1()})},
        {"updatedAt", qsl_fixture_updated_at()}
    };
}

inline nlohmann::json
qsl_fixture_satellite_payload()
{
    return nlohmann::json{
        {"id", "9Dubm7RH4VBRbNCMfLIjlnOBlUWAYVKQzq6hIiQYVKs"},
        {"qsl", {
            {"qsoDateUtc", "2026-04-10"},
            {"sat", "AO91"},
            {"crossBand", true},
            {"crossMode", true},
            {"call1", {
                {"callsign", "K1ABC"},
                {"band", "2m"},
                {"mode", "SSB"},
                {"revision", 0},
                {"awards", {{"usState", "CT"}}}
            }},
            {"call2", {
                {"callsign", "W2DEF"},
                {"band", "70cm"},
                {"mode", "FM"},
                {"revision", 0},
                {"awards", {{"usState", "NY"}}}
            }}
        }},
        {"signedBy", nlohmann::json::array({qsl_fixture_signer1()})},
        {"updatedAt", qsl_fixture_updated_at()}
    };
}

inline nlohmann::json
qsl_fixture_revisions_payload()
{
    return nlohmann::json{
        {"id", "EtKXew84N2DlzaC305z-UfbVGu7N1a7YeX5i-CnEArs"},
        {"qsl", {
            {"qsoDateUtc", "2026-04-10"},
            {"call1", {
                {"callsign", "K1ABC"},
                {"band", "20m"},
                {"mode", "FT8"},
                {"revision", 0},
                {"awards", {{"grid4", "FN31"}}}
            }},
            {"call2", {
                {"callsign", "W2DEF"},
                {"band", "20m"},
                {"mode", "FT8"},
                {"revision", 3},
                {"awards", {{"grid4", "FN23"}}}
            }}
        }},
        {"signedBy", nlohmann::json::array({qsl_fixture_signer1()})},
        {"updatedAt", qsl_fixture_updated_at()}
    };
}

inline nlohmann::json
qsl_fixture_advisory_payload()
{
    nlohmann::json payload = qsl_fixture_same_band_payload();
    payload["advisories"] = nlohmann::json::array({
        {
            {"advisory", {
                {"reason", "revision_conflict"},
                {"resubmit", nlohmann::json::array({"K1ABC"})},
                {"revision", nlohmann::json::array({0})}
            }},
            {"signedBy", nlohmann::json::array({qsl_fixture_signer2()})}
        }
    });
    return payload;
}

inline nlohmann::json
qsl_fixture_both_advisory_payload()
{
    nlohmann::json payload = qsl_fixture_same_band_payload();
    payload["advisories"] = nlohmann::json::array({
        {
            {"advisory", {
                {"reason", "revision_conflict"},
                {"resubmit", nlohmann::json::array({"K1ABC", "W2DEF"})},
                {"revision", nlohmann::json::array({0, 0})}
            }},
            {"signedBy", nlohmann::json::array({qsl_fixture_signer2()})}
        }
    });
    return payload;
}

} // namespace dqvn_test

#endif // DQVN_TEST_QSL_FIXTURES_H
