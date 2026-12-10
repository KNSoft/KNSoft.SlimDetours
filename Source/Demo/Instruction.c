/*
 * This demo compiled with platform specified assembly source to hook functions with customized instructions.
 * 
 * Run "Demo.exe -Run Instruction".
 */

#include "Demo.h"
#include "Instruction.inl"

typedef
_Function_class_(FN_INSTRUCTION)
ULONG_PTR
_cdecl
FN_INSTRUCTION(VOID);

#if defined(_M_X64) && !defined(_M_ARM64EC)

EXTERN_C FN_INSTRUCTION SimpleInstructionFunc1X64;

#elif defined(_M_IX86)

EXTERN_C FN_INSTRUCTION SimpleInstructionFunc1X86;

#endif

static
_Function_class_(FN_INSTRUCTION)
ULONG_PTR
_cdecl
Hooked_InstructionFunc(VOID)
{
    return (ULONG_PTR)PRESET_RETURN_VALUE * 2;
}

static FN_INSTRUCTION* g_apfnInstructionFunctions[] = {
#if defined(_M_X64) && !defined(_M_ARM64EC)
    &SimpleInstructionFunc1X64,
#elif defined(_M_IX86)
    &SimpleInstructionFunc1X86,
#endif
    NULL
};

#if defined(_M_ARM64EC)

_Must_inspect_result_
static
NTSTATUS
AllocateInstructionTestCode(
    _Outptr_result_bytebuffer_(PAGE_SIZE) PVOID* ppCode,
    _In_ BOOL fEcCode)
{
    SIZE_T RegionSize = PAGE_SIZE;

    *ppCode = NULL;
    if (fEcCode)
    {
        MEM_EXTENDED_PARAMETER Parameter = { 0 };

        Parameter.Type = MemExtendedParameterAttributeFlags;
        Parameter.ULong64 = MEM_EXTENDED_PARAMETER_EC_CODE;
        return NtAllocateVirtualMemoryEx(NtCurrentProcess(),
                                         ppCode,
                                         &RegionSize,
                                         MEM_COMMIT | MEM_RESERVE,
                                         PAGE_EXECUTE_READWRITE,
                                         &Parameter,
                                         1);
    }

    return NtAllocateVirtualMemory(NtCurrentProcess(),
                                   ppCode,
                                   0,
                                   &RegionSize,
                                   MEM_COMMIT | MEM_RESERVE,
                                   PAGE_EXECUTE_READWRITE);
}

_Must_inspect_result_
static
NTSTATUS
FreeInstructionTestCode(
    _Frees_ptr_opt_ PVOID pCode)
{
    if (pCode == NULL)
    {
        return STATUS_SUCCESS;
    }

    SIZE_T RegionSize = 0;
    return NtFreeVirtualMemory(NtCurrentProcess(), &pCode, &RegionSize, MEM_RELEASE);
}

#endif

#if defined(_M_ARM64) && !defined(_M_ARM64EC)
static
VOID
TestArm64PcRelativeCopies(
    _Inout_ UNITTEST_RESULT* TEST_PARAMETER_RESULT)
{
    enum { MiB = 1 << 20 };
    static const struct
    {
        LONG Delta;
        ULONG Expected;
    } Cases[] = {
        { -3 * MiB, 0xD503201F }, // NOP
        { -MiB - 4, 0xD503201F },
        { -MiB,     0xD8800008 }, // PRFM PLIL1KEEP, .-1048576
        { MiB - 4,  0xD87FFFE8 }, // PRFM PLIL1KEEP, .+1048572
        { MiB,      0xD503201F },
        { 3 * MiB,  0xD503201F },
    };
    // A single data allocation makes the distances independent of ASLR.
    PBYTE Buffer = VirtualAlloc(NULL, 6 * MiB + 2 * sizeof(ULONG), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    TEST_OK(Buffer != NULL);
    if (Buffer == NULL)
    {
        return;
    }

    PBYTE Target = Buffer + 3 * MiB;
    PULONG Src = (PULONG)Target + 1;
    *Src = 0xD8FFFFE8; // PRFM PLIL1KEEP, .-4
    for (ULONG i = 0; i < ARRAYSIZE(Cases); i++)
    {
        PULONG Dst = (PULONG)(Target - Cases[i].Delta);
        LONG Extra = -1;
        Dst[0] = Dst[1] = 0xCCCCCCCC;
        if (SlimDetoursCopyInstruction(Dst, Src, NULL, &Extra) == Src + 1 &&
            Extra == 0 && Dst[0] == Cases[i].Expected && Dst[1] == 0xCCCCCCCC)
        {
            TEST_RESULT(Pass);
        } else
        {
            TEST_FAIL("Incorrect PRFM copy at delta %ld: word=%08lX extra=%ld", Cases[i].Delta, Dst[0], Extra);
        }
    }
    // ADR XZR, . expands here: the page offset is nonzero and must not be added to SP.
    PULONG Dst = (PULONG)Buffer;
    LONG Extra = -1;
    *Src = 0x1000001F;
    Dst[2] = 0xCCCCCCCC;
    TEST_OK(SlimDetoursCopyInstruction(Dst, Src, NULL, &Extra) == Src + 1);
    TEST_OK(Extra == 4 && Dst[0] == 0x9000181F && Dst[1] == 0xD503201F && Dst[2] == 0xCCCCCCCC);
    *Src = 0x10000000; // ADR X0, . still expands to ADRP X0; ADD X0, X0, #4.
    TEST_OK(SlimDetoursCopyInstruction(Dst, Src, NULL, &Extra) == Src + 1);
    TEST_OK(Extra == 4 && Dst[0] == 0x90001800 && Dst[1] == 0x91001000);
    TEST_OK(VirtualFree(Buffer, 0, MEM_RELEASE));
}

static
VOID
TestArm64LiteralGetter(
    _Inout_ UNITTEST_RESULT* TEST_PARAMETER_RESULT,
    _In_ ULONG Op,
    _In_ BOOL AllowNear,
    _In_ BOOL ReadOnly)
{
    enum { MiB = 1 << 20 };
    const ULONG_PTR A = 7, B = 0x18000000BULL;
    SYSTEM_INFO Info;
    GetSystemInfo(&Info);
    const ULONG Page = Info.dwPageSize;
    PBYTE Arena = VirtualAlloc(NULL, 8 * MiB, MEM_RESERVE, PAGE_NOACCESS);
    if (Arena == NULL)
    {
        TEST_FAIL("Could not reserve the literal test arena: %lu", GetLastError());
        return;
    }
    PBYTE Center = Arena + 4 * MiB;
    if (AllowNear)
    {
        // Keep only two pages in the middle; the surrounding space is free for the allocator.
        if (!VirtualFree(Arena, 0, MEM_RELEASE))
        {
            TEST_FAIL("Could not release the test reservation: %lu", GetLastError());
            return;
        }
        Arena = VirtualAlloc(Center, 2 * Page, MEM_RESERVE, PAGE_NOACCESS);
        if (Arena == NULL)
        {
            TEST_FAIL("Could not reserve the getter and data pages: %lu", GetLastError());
            return;
        }
    }
    if (VirtualAlloc(Center, 2 * Page, MEM_COMMIT, PAGE_READWRITE) == NULL)
    {
        TEST_FAIL("Could not commit the getter and data pages: %lu", GetLastError());
        goto Cleanup;
    }

    // Test both signs of the source immediate, with the literal load in the second word.
    PULONG Code = (PULONG)(Op == 0x98000000 ? Center + Page : Center);
    volatile ULONG_PTR* Slot = (volatile ULONG_PTR*)(Op == 0x98000000 ? Center : Center + Page);
    const LONG Offset = (LONG)((PBYTE)Slot - (PBYTE)(Code + 1));
    Code[0] = 0xD503201F; // NOP
    Code[1] = Op | (((ULONG)(Offset / 4) & 0x7FFFF) << 5);
    Code[2] = 0xD65F03C0; // RET X30
    *Slot = A;
    DWORD OldProtect;
    if (!VirtualProtect(Code, Page, PAGE_EXECUTE_READ, &OldProtect) ||
        !FlushInstructionCache(GetCurrentProcess(), Code, 3 * sizeof(ULONG)) ||
        (ReadOnly && !VirtualProtect((PVOID)Slot, Page, PAGE_READONLY, &OldProtect)))
    {
        TEST_FAIL("Could not finalize the getter fixture: %lu", GetLastError());
        goto Cleanup;
    }

    FN_INSTRUCTION* Getter = (FN_INSTRUCTION*)Code;
    TEST_OK(Getter() == A);
    HRESULT hr = SlimDetoursInlineHook(TRUE, (PVOID*)&Getter, Hooked_InstructionFunc);
    if (FAILED(hr))
    {
        TEST_FAIL("Could not attach the literal getter: %08lX", hr);
        goto Cleanup;
    }
    if (AllowNear && !ReadOnly)
    {
        PULONG Load = (PULONG)Getter + 1;
        const LONG64 Delta = (LONG64)(ULONG_PTR)Slot - (LONG64)(ULONG_PTR)Load;
        if (Delta >= -MiB && Delta < MiB && *Load == (Op | (((ULONG)(Delta / 4) & 0x7FFFF) << 5)))
        {
            *Slot = B;
            const ULONG_PTR Expected = Op == 0x18000000 ? (ULONG)B :
                                       Op == 0x98000000 ? (ULONG_PTR)(LONG64)(LONG)B : B;
            const ULONG_PTR Observed = Getter();
            if (Observed == Expected)
            {
                TEST_RESULT(Pass);
            } else
            {
                TEST_FAIL("Getter op=%08lX returned %I64X, expected %I64X", Op, Observed, Expected);
            }
        } else
        {
            TEST_FAIL("Getter lost its literal load: op=%08lX delta=%I64d", Op, Delta);
        }
    } else
    {
        // The 8 MiB reservation excludes all reachable trampolines. Attach must still work.
        TEST_OK(Getter() == A);
    }
    hr = SlimDetoursInlineHook(FALSE, (PVOID*)&Getter, Hooked_InstructionFunc);
    TEST_OK(SUCCEEDED(hr));
    if (FAILED(hr))
    {
        return; // The library may still reference this arena.
    }
    TEST_OK(Getter == (FN_INSTRUCTION*)Code);
Cleanup:
    TEST_OK(VirtualFree(Arena, 0, MEM_RELEASE));
}
#endif

TEST_FUNC(Instruction)
{
    HRESULT hr;
    FN_INSTRUCTION *pfn1, *pfn2;

#if defined(_M_ARM64) && !defined(_M_ARM64EC)
    TestArm64PcRelativeCopies(TEST_PARAMETER_RESULT);
    TestArm64LiteralGetter(TEST_PARAMETER_RESULT, 0x18000000, TRUE, FALSE); // LDR W0
    TestArm64LiteralGetter(TEST_PARAMETER_RESULT, 0x58000000, TRUE, FALSE); // LDR X0
    TestArm64LiteralGetter(TEST_PARAMETER_RESULT, 0x98000000, TRUE, FALSE); // LDRSW X0
    TestArm64LiteralGetter(TEST_PARAMETER_RESULT, 0x58000000, FALSE, FALSE);
    TestArm64LiteralGetter(TEST_PARAMETER_RESULT, 0x58000000, FALSE, TRUE);
#endif

#if defined(_M_IX86) || (defined(_M_X64) && !defined(_M_ARM64EC))
    // Decode data only; these tests do not require AVX-512 or AVX10 hardware.
    struct
    {
        BYTE Length;
        BYTE Code[16];
    } Cases[] = {
        { 6,  { 0x62, 0xF5, 0x7E, 0x08, 0x39, 0xC1 } }, // MAP5 VCVTPS2BF8
        { 11, { 0x62, 0xF5, 0x7E, 0x08, 0x39, 0x84, 0x4B, 1, 2, 3, 4 } }, // SIB + disp32
        { 6,  { 0x62, 0xF5, 0x7D, 0x48, 0x78, 0xC1 } }, // MAP5 VCVTTPH2UQQ
        { 6,  { 0x62, 0xF5, 0x7F, 0x48, 0x7A, 0xC0 } }, // MAP5 VCVTUDQ2PH
        { 6,  { 0x62, 0xF5, 0x7D, 0x48, 0x7B, 0xC0 } }, // MAP5 VCVTPH2QQ
        { 6,  { 0x62, 0xF1, 0x7D, 0x48, 0x78, 0xC1 } }, // MAP1 VCVTTPS2UQQ
        { 7,  { 0x62, 0xF3, 0x7C, 0x48, 0xC2, 0xC1, 5 } }, // MAP3 VCMPPH + imm8
    };
    for (ULONG i = 0; i < ARRAYSIZE(Cases); i++)
    {
        BYTE Dst[sizeof(Cases[i].Code)];
        PBYTE Src = Cases[i].Code;
        BYTE Length = Cases[i].Length;
        RtlFillMemory(Dst, sizeof(Dst), 0xCC);
        if (SlimDetoursCopyInstruction(Dst, Src, NULL, NULL) == Src + Length &&
            RtlEqualMemory(Dst, Src, Length) && Dst[Length] == 0xCC)
        {
            TEST_RESULT(Pass);
        } else
        {
            TEST_FAIL("Incorrect copy for EVEX map %u opcode %02X (expected %u bytes)", Src[1] & 7, Src[4], Length);
        }
    }
#endif

#if defined(_M_ARM64EC)
    PVOID pEcCode = NULL;
    PVOID pX64Code = NULL;
    NTSTATUS Status = AllocateInstructionTestCode(&pEcCode, TRUE);

    TEST_OK(NT_SUCCESS(Status));
    if (NT_SUCCESS(Status))
    {
        for (ULONG i = 0; i < 4; i++)
        {
            ((PULONG)pEcCode)[i] = 0x8b0300eb; // add x11, x7, x3
        }
        NtFlushInstructionCache(NtCurrentProcess(), pEcCode, sizeof(ULONG) * 4);

        TEST_OK(RtlIsEcCode((ULONG64)pEcCode));
        TEST_OK(SlimDetoursCodeFromPointer(pEcCode) == pEcCode);
        TEST_OK(SlimDetoursCopyInstruction(NULL, pEcCode, NULL, NULL) == (PBYTE)pEcCode + sizeof(ULONG));

        PULONG Prfm = (PULONG)pEcCode + 64;
        LONG Extra = -1;
        Prfm[0] = 0xD8800000; // PRFM PLDL1KEEP, .-1 MiB; out of reach when copied one word forward
        TEST_OK(SlimDetoursCopyInstruction(Prfm + 1, Prfm, NULL, &Extra) == Prfm + 1);
        TEST_OK(Prfm[1] == 0xD503201F && Extra == 0);
    }

    Status = AllocateInstructionTestCode(&pX64Code, FALSE);
    TEST_OK(NT_SUCCESS(Status));
    if (NT_SUCCESS(Status))
    {
        PBYTE pbX64Code = pX64Code;

        RtlFillMemory(pbX64Code, PAGE_SIZE, 0xcc);
        pbX64Code[16] = 0xeb;
        pbX64Code[17] = 0x00;
        pbX64Code[18] = 0x90;
        pbX64Code[19] = 0x90;

        pbX64Code[32] = 0x48;
        pbX64Code[33] = 0xb8;
        *(UNALIGNED PULONG64)&pbX64Code[34] = PRESET_RETURN_VALUE;
        pbX64Code[42] = 0xc3;
        NtFlushInstructionCache(NtCurrentProcess(), pX64Code, 43);

        TEST_OK(!RtlIsEcCode((ULONG64)pX64Code));
        TEST_OK(SlimDetoursCodeFromPointer(pbX64Code + 16) == pbX64Code + 18);
        TEST_OK(SlimDetoursCopyInstruction(NULL, pbX64Code + 16, NULL, NULL) == pbX64Code + 18);

        pfn2 = pfn1 = (FN_INSTRUCTION*)(pbX64Code + 32);
        TEST_OK(pfn1() == (ULONG_PTR)PRESET_RETURN_VALUE);
        hr = SlimDetoursInlineHook(TRUE, (PVOID*)&pfn1, Hooked_InstructionFunc);
        TEST_OK(SUCCEEDED(hr));
        if (SUCCEEDED(hr))
        {
            TEST_OK(pfn1() == (ULONG_PTR)PRESET_RETURN_VALUE);
            TEST_OK(pfn2() == (ULONG_PTR)PRESET_RETURN_VALUE * 2);

            hr = SlimDetoursInlineHook(FALSE, (PVOID*)&pfn1, Hooked_InstructionFunc);
            TEST_OK(SUCCEEDED(hr));
            if (SUCCEEDED(hr))
            {
                TEST_OK(pfn2() == (ULONG_PTR)PRESET_RETURN_VALUE);
            }
        }
    }

    if (pEcCode != NULL && pX64Code != NULL)
    {
        PBYTE pbX64Code = pX64Code;
        LONG64 BranchOffset =
            (LONG64)(ULONG_PTR)pEcCode -
            (LONG64)(ULONG_PTR)(pbX64Code + 7);

#if !defined(_DEBUG)
        PVOID pTarget = pEcCode;
        hr = SlimDetoursInlineHook(TRUE, &pTarget, pbX64Code + 32);
        TEST_OK(hr == HRESULT_FROM_NT(STATUS_NOT_SUPPORTED));
#endif

        if (BranchOffset == (LONG64)(LONG)BranchOffset)
        {
            pbX64Code[0] = 0xeb;
            pbX64Code[1] = 0x00;
            pbX64Code[2] = 0xe9;
            *(UNALIGNED PLONG)&pbX64Code[3] = (LONG)BranchOffset;
            NtFlushInstructionCache(NtCurrentProcess(), pbX64Code, 7);

            TEST_OK(SlimDetoursCodeFromPointer(pbX64Code) == pEcCode);

            pfn1 = (FN_INSTRUCTION*)pbX64Code;
            hr = SlimDetoursInlineHook(TRUE, (PVOID*)&pfn1, Hooked_InstructionFunc);
            TEST_OK(SUCCEEDED(hr));
            if (SUCCEEDED(hr))
            {
                TEST_OK(RtlIsEcCode((ULONG64)pfn1));
                hr = SlimDetoursInlineHook(FALSE, (PVOID*)&pfn1, Hooked_InstructionFunc);
                TEST_OK(SUCCEEDED(hr));
            }
        } else
        {
            TEST_SKIP("X64 and ARM64EC test code are not within relative branch range");
        }

        for (ULONG InstructionOffset = sizeof(ULONG);
             InstructionOffset <= sizeof(ULONG) * 2;
             InstructionOffset += sizeof(ULONG))
        {
            HANDLE hThread = CreateThread(
                NULL,
                0,
                (LPTHREAD_START_ROUTINE)pEcCode,
                NULL,
                CREATE_SUSPENDED,
                NULL);
            if (hThread != NULL)
            {
                CONTEXT Context = { 0 };

                Context.ContextFlags = CONTEXT_CONTROL;
                Status = NtGetContextThread(hThread, &Context);
                TEST_OK(NT_SUCCESS(Status));
                if (NT_SUCCESS(Status))
                {
                    Context.CONTEXT_PC = (ULONG_PTR)pEcCode + InstructionOffset;
                    Status = NtSetContextThread(hThread, &Context);
                    TEST_OK(NT_SUCCESS(Status));
                }

                if (NT_SUCCESS(Status))
                {
                    pfn1 = (FN_INSTRUCTION*)pEcCode;
                    hr = SlimDetoursInlineHook(TRUE, (PVOID*)&pfn1, Hooked_InstructionFunc);
                    TEST_OK(SUCCEEDED(hr));
                    if (SUCCEEDED(hr))
                    {
                        Context.ContextFlags = CONTEXT_CONTROL;
                        Status = NtGetContextThread(hThread, &Context);
                        TEST_OK(NT_SUCCESS(Status));
                        if (NT_SUCCESS(Status))
                        {
                            TEST_OK(Context.CONTEXT_PC == (ULONG_PTR)pfn1 + InstructionOffset);
                        }

                        hr = SlimDetoursInlineHook(FALSE, (PVOID*)&pfn1, Hooked_InstructionFunc);
                        TEST_OK(SUCCEEDED(hr));
                        if (SUCCEEDED(hr))
                        {
                            Context.ContextFlags = CONTEXT_CONTROL;
                            Status = NtGetContextThread(hThread, &Context);
                            TEST_OK(NT_SUCCESS(Status));
                            if (NT_SUCCESS(Status))
                            {
                                TEST_OK(Context.CONTEXT_PC == (ULONG_PTR)pEcCode + InstructionOffset);
                            }
                        }
                    }
                }

                NtTerminateThread(hThread, STATUS_SUCCESS);
                NtClose(hThread);
            } else
            {
                TEST_SKIP("Failed to create suspended instruction test thread");
            }
        }
    }

    TEST_OK(NT_SUCCESS(FreeInstructionTestCode(pX64Code)));
    TEST_OK(NT_SUCCESS(FreeInstructionTestCode(pEcCode)));
#endif

    for (ULONG i = 0; i < ARRAYSIZE(g_apfnInstructionFunctions) && g_apfnInstructionFunctions[i] != NULL; i++)
    {
        pfn2 = pfn1 = g_apfnInstructionFunctions[i];
        if (pfn1() != (ULONG_PTR)PRESET_RETURN_VALUE)
        {
            TEST_SKIP("Instruction Function #%lu did not return the preset value", i);
            continue;
        }
        hr = SlimDetoursInlineHook(TRUE, (PVOID*)&pfn1, Hooked_InstructionFunc);
        TEST_OK(SUCCEEDED(hr));
        if (SUCCEEDED(hr))
        {
            TEST_OK(pfn1() == (ULONG_PTR)PRESET_RETURN_VALUE);
            TEST_OK(pfn2() == (ULONG_PTR)PRESET_RETURN_VALUE * 2);
        }
        hr = SlimDetoursInlineHook(FALSE, (PVOID*)&pfn1, Hooked_InstructionFunc);
        TEST_OK(SUCCEEDED(hr));
        if (SUCCEEDED(hr))
        {
            TEST_OK(pfn2() == (ULONG_PTR)PRESET_RETURN_VALUE);
        }
    }
}
