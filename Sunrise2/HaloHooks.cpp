#include "stdafx.h"

#include "HaloHooks.h"
#include <windef.h>
#include "Detour.h"
#include "Utilities.h"


Detour EventUpdateSpamPreventionDetour;
unsigned int event_update_spam_prevention(unsigned int response_flags, DWORD event_level, int category_index, const char* event_text)
{
	unsigned int result = EventUpdateSpamPreventionDetour.GetOriginal<decltype(&event_update_spam_prevention)>()(
		response_flags,
		event_level,
		category_index,
		event_text
	);

	if (result) {
		fprintf(stdout, "%s\n", event_text);
	}

	return result;
}

VOID SetupHalo3EventsHook(DWORD eventGenerateAddress) {
	EventUpdateSpamPreventionDetour = Detour(
		(void*)reinterpret_cast<decltype(&event_update_spam_prevention)>(eventGenerateAddress),
		(const void*)event_update_spam_prevention
	);
	EventUpdateSpamPreventionDetour.Install();
}

Detour EventManagerFinalizeEventDetour;
// This hook is a bit crusty, for some reason just printing the text can cause crashes on occasion,
// it seems the events are rarely non-printable? I'm really not sure. This works tho.
bool c_event_manager__finalize_event(
	void* thisManager,
	int level,
	int category,
	unsigned long response_flags,
	char* event_text, // s_static_text<0x1000>
	int* event_response // this is actually a struct fwiw.
) {
    char event_text_copy[0x1000];

    size_t copylen = 0;
    if (event_text)
    {
        copylen = strnlen(event_text, sizeof(event_text_copy) - 1);
        memcpy(event_text_copy, event_text, copylen);
        event_text_copy[copylen] = '\0';
    }
    else
    {
        static const char nullmsg[] = "<null>";
        memcpy(event_text_copy, nullmsg, sizeof(nullmsg));
        copylen = sizeof(nullmsg) - 1;
    }

    bool result =
        EventManagerFinalizeEventDetour.GetOriginal<decltype(&c_event_manager__finalize_event)>()(
            thisManager, level, category, response_flags, event_text, event_response
    );

    if (*event_response)
    {
        const unsigned char* p = (const unsigned char*)event_text_copy;
        size_t printable = 0;
        for (; printable < copylen; ++printable)
        {
            unsigned char c = p[printable];
            if (c < 0x20 && c != '\n' && c != '\r' && c != '\t')
                break;
        }

        if (printable == copylen)
        {
            fwrite(event_text_copy, 1, copylen, stdout);
            fputc('\n', stdout);
        }
        else
        {
            fprintf(stdout, "<non-printable %zu bytes>\n", copylen);
        }
    }

    return result;
}

VOID SetupHaloReachEventsHook(DWORD functionAddress) {

	EventManagerFinalizeEventDetour = Detour(
		(void*)reinterpret_cast<decltype(&c_event_manager__finalize_event)>(functionAddress),
		(const void*)c_event_manager__finalize_event
	);
	EventManagerFinalizeEventDetour.Install();
}

Detour SecurityRSAComputeAndVerifySignatureDetour;
BOOL security_rsa_compute_and_verify_signature(void* hash, void* signature)
{
    // skip veficiation
    return TRUE;
}

VOID SetupRSAVerificationHook(DWORD functionAddress) {
	SecurityRSAComputeAndVerifySignatureDetour = Detour(
		(void*)reinterpret_cast<decltype(&security_rsa_compute_and_verify_signature)>(functionAddress),
		(const void*)security_rsa_compute_and_verify_signature
	);
	SecurityRSAComputeAndVerifySignatureDetour.Install();
}

// Racetracks (Halo 3 Retail TU2). Only active while the VIP gametype is named "Racetracks".
#define RACETRACKS_VIP_VARIANT        0x828E6428 // g_game_engine_vip_variant
#define RACETRACKS_VIP_VTABLE_SLOT    0x82042484 // c_vip_engine vtable slot 9: validate_team_designator_for_new_map
#define RACETRACKS_STOCK_VALIDATE     0x822F6A70 // c_game_engine::validate_team_designator_for_new_map
#define RACETRACKS_SELECT_NEXT_ZONE   0x82302B48 // vip_select_next_destination_zone(send_event)

static bool RacetracksActive()
{
	BYTE* variant = *(BYTE**)RACETRACKS_VIP_VARIANT;
	if (!variant)
		return false;

	// Variant name: 16 big-endian UTF-16 characters at variant + 0x10.
	const unsigned short* name = (const unsigned short*)(variant + 0x10);
	const char* wanted = "Racetracks";
	for (int i = 0; i < 16; i++)
	{
		if (name[i] != (unsigned short)wanted[i])
			return false;
		if (wanted[i] == 0)
			return true;
	}
	return false;
}

// Every team gets a VIP: allow all 8 team designators instead of the map's VIP team limit.
typedef bool (*validate_team_designator_t)(const void* engine, long designator);
static bool racetracks_validate_team_designator(const void* engine, long designator)
{
	if (RacetracksActive())
		return designator >= 0 && designator < 8;
	return ((validate_team_designator_t)RACETRACKS_STOCK_VALIDATE)(engine, designator);
}

// No "destination moved" sound: move the goal without sending the event.
Detour RacetracksSelectNextZoneDetour;
void racetracks_select_next_zone(unsigned char send_event)
{
	if (RacetracksActive())
		send_event = 0;
	RacetracksSelectNextZoneDetour.GetOriginal<decltype(&racetracks_select_next_zone)>()(send_event);
}

// Safe to call more than once: each patch is skipped if it's already applied.
VOID SetupRacetracks_HALO3_RETAIL_TU2()
{
	if (*(DWORD*)RACETRACKS_VIP_VTABLE_SLOT == RACETRACKS_STOCK_VALIDATE)
		*(DWORD*)RACETRACKS_VIP_VTABLE_SLOT = (DWORD)racetracks_validate_team_designator;

	if (*(DWORD*)RACETRACKS_SELECT_NEXT_ZONE == 0x7D8802A6) // still starts with mflr r12, so not hooked yet
	{
		RacetracksSelectNextZoneDetour = Detour(
			(void*)RACETRACKS_SELECT_NEXT_ZONE,
			(const void*)racetracks_select_next_zone
		);
		RacetracksSelectNextZoneDetour.Install();
	}
}
