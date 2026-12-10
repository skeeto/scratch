// Advent of Code 2026 Day 5
//
// This was the first program I've written by hand in ~9 months. No rustiness,
// but I don't miss this (now) agonizingly slow development process.
//
// https://adventofcode.com/2026/day/5
// This is free and unencumbered software released into the public domain.
#include <stddef.h>

#define lenof(a)    (iz)(sizeof(a) / sizeof((a)[0]))
#define affirm(c)   while (!(c)) __builtin_trap()

typedef signed char         i8;
typedef unsigned char       u8;
typedef short               i16;
typedef int                 b32;
typedef int                 i32;
typedef ptrdiff_t           iz;

#define S(s)    (Str){(u8 *)s, sizeof(s)-1}
typedef struct {
    u8 *data;
    iz  len;
} Str;

typedef struct {
    Str head;
    Str tail;
} Cut;

// Split on first whitespace, before and after.
static Cut cut(Str s)
{
    u8 *beg = s.data;
    u8 *cut = s.data;
    u8 *end = s.data + s.len;
    for (; cut<end && *cut>' '; cut++) {}
    b32 match = cut < end;
    Cut r = {
        {beg, cut-beg},
        {cut+match, end-(cut+match)},
    };
    return r;
}

typedef struct {
    i32 op;
    i16 a;
    i16 b;
} Op;

enum {
    OP_PUSH,
    OP_MUL,
    OP_DIV,
    OP_TR,
    OP_OCT,
};

static i32 parse(Str s, Op *ops, i32 cap)
{
    i32 len = 0;
    Cut r = {.tail = s};
    for (; r.tail.len; len++) {
        affirm(len < cap);
        r = cut(r.tail);
        if (r.head.len == 0) break;  // trailing newline

        affirm(r.head.len > 2);
        affirm(r.head.data[0] == '[');
        affirm(r.head.data[r.head.len-1] == ']');

        switch (r.head.len) {
        default: affirm(0);
        case 3:
            ops[len] = (Op){OP_PUSH, r.head.data[1]-'0'};
            break;
        case 4:
            switch (r.head.data[1]) {
            default: affirm(0);
            case '*':
                ops[len] = (Op){OP_MUL, r.head.data[2]-'0'};
                break;
            case '/':
                ops[len] = (Op){OP_DIV, r.head.data[2]-'0'};
                break;
            }
            break;
        case 5:
            ops[len] = (Op){OP_OCT};
            break;
        case 6:
            if (r.head.data[1] == 'b') {
                ops[len] = (Op){OP_DIV, 10};
            } else {
                ops[len] = (Op){OP_TR, r.head.data[1]-'0', r.head.data[4]-'0'};
            }
            break;
        }
    }
    return len;
}

typedef struct {
    i8  vals[10000];  // 4-digit keys
    i32 sum;
} Map;

// Insert key+value if new or if the value is larger than the existing.
static b32 insert(Map *map, i16 key, i8 value)
{
    affirm(value > 0);
    affirm(key>0 && key<=9999);
    if (value > map->vals[key]) {
        map->sum += map->vals[key] ? 0 : key;
        map->vals[key] = value;
        return true;
    }
    return false;
}

static i16 apply(i16 d, Op op)
{
    i32 r = 0;
    i32 s = 1;

    switch (op.op) {
    default: affirm(0);
    case OP_TR:
        if (!op.a && !d) return op.b;
        for (; d; d /= 10, s *= 10) {
            i16 v = d % 10;
            r += s * (v==op.a ? op.b : v);
        }
        break;
    case OP_OCT:
        for (; d; d /= 8, s *= 10) {
            r += d%8 * s;
        }
        break;
    case OP_PUSH: r = d*10 + op.a; break;
    case OP_MUL:  r = d * op.a;    break;
    case OP_DIV:  r = d / op.a;    break;
    }

    return r<10000 ? (i16)r : -1;
}

static i32 visit(i16 d, i8 nsteps, Op *ops, i32 nops, Map *map)
{
    for (i32 i = 0; nsteps && i<nops; i++) {
        i16 next = apply(d, ops[i]);
        if (next>0 && insert(map, next, nsteps)) {
            visit(next, nsteps-1, ops, nops, map);
        }
    }
    return map->sum;
}

typedef struct {
    i32 part1;
    i32 part2;
} Solution;

static Solution solve(Str input)
{
    enum { infinity = 127 };

    Op ops[32] = {};
    i32 nops = parse(input, ops, lenof(ops));

    Solution r = {};
    r.part1 = visit(0,        3, ops, nops, &(Map){});
    r.part2 = visit(0, infinity, ops, nops, &(Map){});
    return r;
}


#include <stdio.h>

int main()
{
    // Tests
    affirm(apply(0, (Op){OP_PUSH, 9}) == 9);
    affirm(apply(12, (Op){OP_PUSH, 9}) == 129);
    affirm(apply(12, (Op){OP_MUL, 9}) == 12*9);
    affirm(apply(123, (Op){OP_MUL, 9}) == 123*9);
    affirm(apply(123, (Op){OP_DIV, 2}) == 123/2);
    affirm(apply(12, (Op){OP_DIV, 2}) == 12/2);
    affirm(apply(2123, (Op){OP_TR, 1, 9}) == 2923);
    affirm(apply(1111, (Op){OP_TR, 1, 9}) == 9999);
    affirm(apply(0, (Op){OP_TR, 0, 8}) == 8);
    affirm(apply(80, (Op){OP_TR, 0, 8}) == 88);
    affirm(apply(123, (Op){OP_OCT}) == 173);
    affirm(apply(173, (Op){OP_OCT}) == 255);
    affirm(apply(26, (Op){OP_DIV, 10}) == 2);
    affirm(apply(6, (Op){OP_DIV, 10}) == 0);
    affirm(apply(0, (Op){OP_DIV, 10}) == 0);
    affirm(solve(S("[9] [*9] [/2] [1->9] [oct] [bksp]")).part1 == 4268);

    u8 buf[1024] = {};
    Str input = {buf, (iz)fread(buf, 1, sizeof(buf), stdin)};
    Solution r = solve(input);
    printf("%d\n%d\n", r.part1, r.part2);
}
