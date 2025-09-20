//修改头文件
#pragma once
#include<iostream>
#include"cipher.h"
#include<fstream>
#include<bitset>
#include<random>
#include<cstdint> // for uint64_t
using namespace std;
typedef uint8_t u8;  // 在头文件中定义别名
typedef uint16_t u16;
typedef uint32_t u32;




u8 Sbox(u8 input, bool choice); // 使用u8声明
void produce_config();
unsigned  round_key_init();
void renew(u8 Wi);
void init_cipher();
void out_kstream(int keystream_size);