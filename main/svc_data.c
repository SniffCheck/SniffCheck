#include "svc_data.h"

#include <string.h>

static void decode_fast_pair(const uint8_t *p, size_t n, svc_data_t *out)
{
    if (n == 3) {
        out->fp_model_id = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
        out->fp_model_id_valid = true;
        out->paired        = false;
        out->pairing_known = true;
        return;
    }
    if (n < 1) return;

    out->fp_version = (uint8_t)(p[0] >> 4);

    out->paired        = true;
    out->pairing_known = true;

    if (n >= 2) {
        uint8_t filt_len = (uint8_t)(p[1] >> 4);
        if ((size_t)filt_len + 2u <= n)
            out->fp_account_key_filter_len = filt_len;
    }
}

static void decode_eddystone(const uint8_t *p, size_t n, svc_data_t *out)
{
    if (n < 1) return;
    switch (p[0]) {
    case 0x00: out->eddystone_frame = EDDYSTONE_UID; break;
    case 0x10: out->eddystone_frame = EDDYSTONE_URL; break;
    case 0x20: out->eddystone_frame = EDDYSTONE_TLM; break;
    case 0x30: out->eddystone_frame = EDDYSTONE_EID;
               out->ephemeral_id = true;
               break;
    default:   out->eddystone_frame = EDDYSTONE_NONE; break;
    }
}

bool svc_data_decode(const uint8_t *sd, size_t len, svc_data_t *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));

    if (!sd || len < 2) {
        out->kind = SVC_DATA_NONE;
        return false;
    }

    out->uuid = (uint16_t)sd[0] | ((uint16_t)sd[1] << 8);
    const uint8_t *p = sd + 2;
    size_t n = len - 2;
    out->payload_len = (uint8_t)(n > 255 ? 255 : n);

    switch (out->uuid) {
    case SVC_UUID_FAST_PAIR:
        out->kind = SVC_DATA_FAST_PAIR;
        decode_fast_pair(p, n, out);
        break;

    case SVC_UUID_EXPOSURE_NOTIF:

        out->kind = SVC_DATA_EXPOSURE_NOTIF;
        out->ephemeral_id = true;
        break;

    case SVC_UUID_TILE:

        out->kind = SVC_DATA_TILE;
        break;

    case SVC_UUID_SAMSUNG_FIND:

        out->kind = SVC_DATA_SAMSUNG_FIND;
        break;

    case SVC_UUID_EDDYSTONE:
        out->kind = SVC_DATA_EDDYSTONE;
        decode_eddystone(p, n, out);
        break;

    case SVC_UUID_DRONE_RID:

        out->kind = SVC_DATA_DRONE_RID;
        break;

    default:
        out->kind = SVC_DATA_UNKNOWN;
        break;
    }
    return true;
}

const char *svc_data_kind_name(svc_data_kind_t k)
{
    switch (k) {
    case SVC_DATA_NONE:           return "none";
    case SVC_DATA_FAST_PAIR:      return "Fast Pair";
    case SVC_DATA_EXPOSURE_NOTIF: return "Exposure Notif";
    case SVC_DATA_TILE:           return "Tile";
    case SVC_DATA_SAMSUNG_FIND:   return "Samsung Find";
    case SVC_DATA_EDDYSTONE:      return "Eddystone";
    case SVC_DATA_DRONE_RID:      return "Drone ID";
    case SVC_DATA_UNKNOWN:        return "Service data";
    default:                      return "Service data";
    }
}

bool svc_data_is_exposure(const svc_data_t *sd)
{
    if (!sd) return false;
    switch (sd->kind) {

    case SVC_DATA_FAST_PAIR:      return sd->paired;

    case SVC_DATA_TILE:
    case SVC_DATA_SAMSUNG_FIND:   return true;

    case SVC_DATA_EXPOSURE_NOTIF: return false;

    case SVC_DATA_EDDYSTONE:      return sd->eddystone_frame == EDDYSTONE_UID;

    default:                      return false;
    }
}

const char *svc_data_finding(const svc_data_t *sd)
{
    if (!sd) return "Nothing to report.";

    switch (sd->kind) {
    case SVC_DATA_FAST_PAIR:
        if (sd->paired)
            return "Paired to an account. It carries a key filter so the "
                   "account that owns it can recognise it, which means it can "
                   "be found by whoever holds that account.";
        if (sd->pairing_known)
            return "In pairing mode, advertising a model number and not yet "
                   "bound to anybody.";
        return "A Fast Pair device. This advert does not say whether it is "
               "paired.";

    case SVC_DATA_EXPOSURE_NOTIF:
        return "Exposure Notification is switched on. The identifier here "
               "rotates with the address every few minutes, so it cannot be "
               "followed - this is what the protocol is supposed to look like.";

    case SVC_DATA_TILE:
        return "A Tile tracker, advertising to be found. Anyone running the "
               "app nearby contributes to locating it.";

    case SVC_DATA_SAMSUNG_FIND:
        return "A Samsung tracker on the SmartThings Find network, "
               "advertising to be found by any Samsung phone that hears it.";

    case SVC_DATA_EDDYSTONE:
        switch (sd->eddystone_frame) {
        case EDDYSTONE_UID:
            return "An Eddystone beacon broadcasting a fixed identifier. It is "
                   "the same identifier to everyone, every time, so it marks "
                   "this spot.";
        case EDDYSTONE_URL: return "An Eddystone beacon broadcasting a web address.";
        case EDDYSTONE_TLM: return "Eddystone telemetry - battery and uptime, no identifier.";
        case EDDYSTONE_EID: return "An Eddystone beacon with an ephemeral "
                                   "identifier, which rotates and cannot be "
                                   "followed without the operator's key.";
        default:            return "An Eddystone beacon of an unrecognised frame type.";
        }

    case SVC_DATA_DRONE_RID:
        return "Remote ID, broadcast by an aircraft as required.";

    case SVC_DATA_UNKNOWN:
        return "This device broadcasts service data under a service we do not "
               "decode. The identity of the service is known; what it is "
               "saying is not.";

    default:
        return "Nothing to report.";
    }
}
