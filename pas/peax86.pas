{ peax86 - follows x86 / x86-64 instructions byte by byte, for the model.

  The model sees only the bytes before the one it predicts, so this keeps
  a small state machine fed with each byte as it is coded: which part of
  an instruction the next byte is (opcode, ModRM, SIB, displacement,
  immediate), the current opcode and the ones before it. On data that is
  not code it parses garbage, which costs nothing but the contexts' use
  (the mixer learns to trust them less there).

  The decoding is for 64-bit mode (REX prefixes, 8-byte moffs); 32-bit
  code differs only in 40-4F and A0-A3, which resynchronize within an
  instruction or two. VEX (C4, C5) is followed; EVEX and 3DNow! are
  approximate. Nothing here needs to be right, only the same on both
  sides: it is a function of the bytes coded so far.

  SPDX-License-Identifier: MIT }
unit peax86;

{$I pea.inc}
{$R-}{$Q-}

interface

const
  { what the next byte is }
  XK_OP = 0;        { the first byte of an instruction }
  XK_PREFIX = 1;    { an opcode after one or more prefixes }
  XK_OP0F = 2;      { the byte after 0F }
  XK_OP3 = 3;       { the byte after 0F 38 or 0F 3A }
  XK_VEX = 4;       { a VEX payload byte }
  XK_MODRM = 5;
  XK_SIB = 6;
  XK_DISP = 7;
  XK_IMM = 8;
  XK_COUNT = 9;

type
  TX86 = record
    Kind: Integer;          { XK_*: what the next byte is }
    Op: Integer;            { the current opcode, with its map in bits 8-9 }
    PrevOp, PrevOp2: Integer;  { the opcodes of the two instructions before }
    ModRM: Integer;         { the current ModRM byte, or 0 }
    Rem: Integer;           { bytes left in the current field (disp, imm) }
    Pfx: Integer;           { bit 0: 66, bit 1: REX.W, bit 2: F2/F3, bit 3: 67 }
    ImmLen: Integer;        { the immediate to read after ModRM / SIB / disp }
    VexLeft, VexMap: Integer;
    Pos: Integer;           { the byte's position within the instruction }
  end;

procedure X86Init(var s: TX86);
procedure X86Step(var s: TX86; b: Byte);

implementation

const
  { one-byte map: bit 0 ModRM; bits 1-3 immediate: 0 none, 1 imm8, 2 imm16,
    3 imm32 (16 with 66), 4 imm16+imm8, 5 moffs, 6 imm32 or imm64 (REX.W),
    7 imm32 always }
  F_M = 1;
  I8 = 1 shl 1; I16 = 2 shl 1; IZ = 3 shl 1; I16_8 = 4 shl 1; IMOFF = 5 shl 1; IV = 6 shl 1; I32 = 7 shl 1;

var
  Map1, Map2: array[0..255] of Byte;

procedure BuildTables;
var i: Integer;
begin
  FillChar(Map1, SizeOf(Map1), 0);
  for i := 0 to $3F do
    case i and 7 of
      0..3: Map1[i] := F_M;
      4: Map1[i] := I8;
      5: Map1[i] := IZ;
    end;
  Map1[$63] := F_M;
  Map1[$68] := IZ; Map1[$69] := F_M or IZ; Map1[$6A] := I8; Map1[$6B] := F_M or I8;
  for i := $70 to $7F do Map1[i] := I8;
  Map1[$80] := F_M or I8; Map1[$81] := F_M or IZ; Map1[$82] := F_M or I8; Map1[$83] := F_M or I8;
  for i := $84 to $8F do Map1[i] := F_M;
  for i := $A0 to $A3 do Map1[i] := IMOFF;
  Map1[$A8] := I8; Map1[$A9] := IZ;
  for i := $B0 to $B7 do Map1[i] := I8;
  for i := $B8 to $BF do Map1[i] := IV;
  Map1[$C0] := F_M or I8; Map1[$C1] := F_M or I8; Map1[$C2] := I16; Map1[$CA] := I16;
  Map1[$C6] := F_M or I8; Map1[$C7] := F_M or IZ; Map1[$C8] := I16_8; Map1[$CD] := I8;
  for i := $D0 to $D3 do Map1[i] := F_M;
  Map1[$D4] := I8; Map1[$D5] := I8;
  for i := $D8 to $DF do Map1[i] := F_M;
  for i := $E0 to $E7 do Map1[i] := I8;
  Map1[$E8] := I32; Map1[$E9] := I32; Map1[$EB] := I8;
  Map1[$F6] := F_M; Map1[$F7] := F_M; Map1[$FE] := F_M; Map1[$FF] := F_M;
  { 0F map }
  FillChar(Map2, SizeOf(Map2), F_M);
  for i in [$05, $06, $07, $08, $09, $0A, $0B, $0C, $0E, $30, $31, $32, $33, $34, $35, $36, $37,
            $77, $A0, $A1, $A2, $A8, $A9, $AA, $C8, $C9, $CA, $CB, $CC, $CD, $CE, $CF] do Map2[i] := 0;
  Map2[$0F] := F_M or I8;
  for i := $70 to $73 do Map2[i] := F_M or I8;
  for i := $80 to $8F do Map2[i] := I32;
  Map2[$A4] := F_M or I8; Map2[$AC] := F_M or I8; Map2[$BA] := F_M or I8;
  Map2[$C2] := F_M or I8; Map2[$C4] := F_M or I8; Map2[$C5] := F_M or I8; Map2[$C6] := F_M or I8;
end;

procedure X86Init(var s: TX86);
begin
  s := Default(TX86);
  s.Kind := XK_OP;
end;

procedure EndInsn(var s: TX86);
begin
  s.PrevOp2 := s.PrevOp;
  s.PrevOp := s.Op;
  s.Kind := XK_OP;
  s.Pfx := 0;
  s.ModRM := 0;
  s.ImmLen := 0;
  s.Rem := 0;
  s.Pos := 0;
end;

{ after the opcode byte (and ModRM's fields): start the immediate or end }
procedure StartImm(var s: TX86);
begin
  if s.ImmLen > 0 then begin
    s.Kind := XK_IMM;
    s.Rem := s.ImmLen;
  end else
    EndInsn(s);
end;

procedure ImmFromFlags(var s: TX86; f: Integer);
begin
  case (f shr 1) and 7 of
    0: s.ImmLen := 0;
    1: s.ImmLen := 1;
    2: s.ImmLen := 2;
    3: if (s.Pfx and 1) <> 0 then s.ImmLen := 2 else s.ImmLen := 4;
    4: s.ImmLen := 3;
    5: if (s.Pfx and 8) <> 0 then s.ImmLen := 4 else s.ImmLen := 8;
    6: if (s.Pfx and 2) <> 0 then s.ImmLen := 8 else if (s.Pfx and 1) <> 0 then s.ImmLen := 2 else s.ImmLen := 4;
    7: s.ImmLen := 4;
  end;
end;

procedure Opcode(var s: TX86; f: Integer);
begin
  ImmFromFlags(s, f);
  if (f and F_M) <> 0 then begin
    s.Kind := XK_MODRM;
  end else
    StartImm(s);
end;

procedure X86Step(var s: TX86; b: Byte);
var f, md, rm: Integer;
begin
  Inc(s.Pos);
  if s.Pos > 15 then begin   { no instruction is longer: resynchronize }
    s.Op := -1;
    EndInsn(s);
    Exit;
  end;
  case s.Kind of
    XK_OP, XK_PREFIX:
      case b of
        $26, $2E, $36, $3E, $64, $65, $F0: s.Kind := XK_PREFIX;
        $66: begin s.Pfx := s.Pfx or 1; s.Kind := XK_PREFIX; end;
        $67: begin s.Pfx := s.Pfx or 8; s.Kind := XK_PREFIX; end;
        $F2, $F3: begin s.Pfx := s.Pfx or 4; s.Kind := XK_PREFIX; end;
        $40..$4F: begin if (b and 8) <> 0 then s.Pfx := s.Pfx or 2; s.Kind := XK_PREFIX; end;
        $0F: s.Kind := XK_OP0F;
        $C4: begin s.VexLeft := 2; s.VexMap := -1; s.Kind := XK_VEX; end;
        $C5: begin s.VexLeft := 1; s.VexMap := 1; s.Kind := XK_VEX; end;
        $F6, $F7:
          begin
            s.Op := b;
            s.ImmLen := 0;
            s.Kind := XK_MODRM;
          end;
      else
        s.Op := b;
        Opcode(s, Map1[b]);
      end;
    XK_OP0F:
      if (b = $38) or (b = $3A) then begin
        s.Op := $200 or b;   { remembered until the opcode itself }
        s.Kind := XK_OP3;
      end else begin
        s.Op := $100 or b;
        Opcode(s, Map2[b]);
      end;
    XK_OP3:
      begin
        if s.Op = ($200 or $3A) then f := F_M or I8 else f := F_M;
        s.Op := (s.Op and $300) or b;
        Opcode(s, f);
      end;
    XK_VEX:
      begin
        if s.VexMap < 0 then s.VexMap := b and 3;
        if s.VexLeft = 1 then begin
          if (b and $80) <> 0 then s.Pfx := s.Pfx and not 2;
        end;
        Dec(s.VexLeft);
        if s.VexLeft = 0 then begin
          { the opcode follows, in map 1 (0F), 2 (0F38) or 3 (0F3A) }
          case s.VexMap of
            2: begin s.Op := $200; s.Kind := XK_OP3; end;
            3: begin s.Op := $23A; s.Kind := XK_OP3; end;
          else
            s.Kind := XK_OP0F;
          end;
        end;
      end;
    XK_MODRM:
      begin
        s.ModRM := b;
        md := b shr 6; rm := b and 7;
        if ((s.Op = $F6) or (s.Op = $F7)) and (((b shr 3) and 7) < 2) then
          if s.Op = $F6 then s.ImmLen := 1
          else if (s.Pfx and 1) <> 0 then s.ImmLen := 2 else s.ImmLen := 4;
        if md = 3 then StartImm(s)
        else if rm = 4 then s.Kind := XK_SIB
        else begin
          if md = 1 then s.Rem := 1
          else if (md = 2) or (rm = 5) then s.Rem := 4
          else s.Rem := 0;
          if s.Rem > 0 then s.Kind := XK_DISP else StartImm(s);
        end;
      end;
    XK_SIB:
      begin
        md := s.ModRM shr 6;
        if md = 1 then s.Rem := 1
        else if (md = 2) or ((md = 0) and ((b and 7) = 5)) then s.Rem := 4
        else s.Rem := 0;
        if s.Rem > 0 then s.Kind := XK_DISP else StartImm(s);
      end;
    XK_DISP:
      begin
        Dec(s.Rem);
        if s.Rem = 0 then StartImm(s);
      end;
    XK_IMM:
      begin
        Dec(s.Rem);
        if s.Rem = 0 then EndInsn(s);
      end;
  end;
end;

initialization
  BuildTables;
end.
