//更改1:typedef unsigned char u8;  
//更改2:新增spsSbox[16]和aesSbox[256],删除s11-s78
//更新3:回流
//更改4:修改renew函数,及使用了renew的地方（注意renew使用时不再需要传参，表示更新一次nfsr）


#include<iostream>
#include"cipher.h"
#include<fstream>
#include<bitset>
#include<random>
#include<cstdint> // for uint64_t

//装载 256bit lfsr寄存器状态
u16 A[16] = { 0xc6da, 0x3f5c, 0x286e, 0x9e1e, 0x3b18, 0x229c, 0x2a23, 0x0c4f, 0x8fc3, 0xdc21, 0x297d, 0x8fd0, 0xd494, 0x8cdc, 0xa5ba, 0x7be0 };
u16 B[16] = { 0x2a54, 0xe437, 0x805b, 0x0958, 0x9a8d, 0x454a, 0xd3af, 0xe001, 0x4325, 0xf2d8, 0xf542, 0x7e34, 0xbd3c, 0x73d3, 0x2da3, 0x04e2 };


u8 nfsr_a[4] = { 0xc6, 0xda, 0x3f, 0x5c };
u8 nfsr_b[4] = { 0x5a, 0xcd, 0x32, 0x97 };
u8 nfsr_c[4] = { 0x2f, 0xab, 0xcf, 0xe7 };
u8 nfsr_d[4] = { 0x83, 0x03, 0xbd, 0xe9 };
//256bit 密钥
u8 key[32] = { 0xc6, 0xda, 0x3f, 0x5c, 0x28, 0x6e, 0x9e, 0x1e, 0x3b, 0x18, 0x22, 0x9c, 0x2a, 0x23, 0x0c, 0x4f, 0x2a, 0x54, 0xe4, 0x37, 0x80, 0x5b, 0x09, 0x58, 0x9a, 0x8d, 0x45, 0x4a, 0xd3, 0xaf, 0xe0, 0x01 };

//			   0xc6, 0xda, 0x3f, 0x5c, 0x28, 0x6e, 0x9e, 0x1e, 0x3b, 0x18, 0x22, 0x9c, 0x2a, 0x23, 0x0c, 0x4f, 0x2a, 0x54, 0xe4, 0x37, 0x80, 0x5b, 0x09, 0x58, 0x9a, 0x8d, 0x45, 0x4a, 0xd3, 0xaf, 0xe0, 0x01
//			   0x8f, 0xc3, 0xdc, 0x21, 0x29, 0x7d, 0x8f, 0xd0, 0xd4, 0x94, 0x8c, 0xdc, 0xa5, 0xba, 0x7b, 0xe0, 0x43, 0x25, 0xf2, 0xd8, 0xf5, 0x42, 0x7e, 0x34, 0xbd, 0x3c, 0x73, 0xd3, 0x2d, 0xa3, 0x04, 0xe2
//			   0x5a, 0xcd, 0x32, 0x97, 0x30, 0x2f, 0xab, 0xcf, 0xe7, 0xc6, 0x8c, 0x65, 0x68, 0x04, 0xc2, 0x83, 0x03, 0xbd, 0xe9, 0x88, 0x3b, 0x06, 0x19, 0x06, 0x9b, 0xa5, 0x56, 0x0b, 0x0d, 0xb3, 0x8d, 0xf8

u8 state_0[16] = { 0x8e, 0xfd, 0xd1, 0x19, 0x97, 0xf0, 0xb5, 0xf1, 0x39, 0x76, 0xdd, 0xd2, 0xad, 0x97, 0xf6, 0x26 };//0000000000
u8 state_1[16] = { 0x4e, 0x38, 0x40, 0x08, 0x81, 0xc1, 0xdc, 0xaa, 0x87, 0x68, 0xdf, 0xde, 0x63, 0x49, 0xf5, 0x9b };
u8 state_2[16] = { 0x4e, 0x16, 0xc0, 0x2b, 0x32, 0x93, 0x58, 0xad, 0x31, 0x19, 0xc4, 0x94, 0x1d, 0x15, 0x85, 0x27 };
// u8 state_3[16] = { 0x5a, 0xcd, 0x32, 0x97, 0x30, 0x2f, 0xab, 0xcf, 0xe7, 0xc6, 0x8c, 0x65, 0x68, 0x04, 0xc2, 0x83 };

//配置参数 1，2，3，4；分别为8bit   8bit   16bit  6bit
unsigned short config1 = 0x00;					//alpha 16bit
u8 config2[15] = { 0x00 };					//上三角矩阵 120比特
unsigned short config3 = 0x0000;      		// 非线性FSM中配置S盒类型  00，01，10，11
u8 config4 = 0x00;					// 数据回流 6bit 高六位
int config_round = 0;

int alpha[16] = { 1,0,1,1,0,1,1,1,0,0,0,1,1,0,1,0 };

int M[16][16] = { {1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,},{0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,},
	{0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,},{0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,},{0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,},
	{0,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,},{0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,1,},{0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,},
	{0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,},{0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,},{0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,},
	{0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,},{0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,},{0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,},
	{0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,},{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1} };


//4输入4输出S盒
int spsSbox[16] = {
	0xb,0xf,0x3,0x2,0xA,0xC,0x9,0x1,0x6,0x7,0x8,0x0,0xE,0x5,0xD,0x4
};
int aesSbox[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

// 回流的设置，选择高6位 高3位S盒的输出 反馈到 低三位S盒的输出中去
u8 reflux = 0x0;
u8 refluxHigh = 0x0;
u8 refluxLow = 0x0;


u16 mul_x(u16 v, u16 c)
{
	if (v & 0x8000)
		return (v << 1) ^ c;
	else
		return (v << 1);
}

u16 mul_x_inv(u16 v, u16 d)
{
	if (v & 0x0001)
		return (v << 1) ^ d;
	else
		return (v << 1);
}


//使用config1 选择S盒，8bit
u8 Sbox(u8 input, bool choice)
{
	if (!choice)
	{
		return aesSbox[input];
	}
	else
	{
		u8 low = input & 0x0F;
		u8 high = (input >> 4) & 0x0F;
		return (spsSbox[high] << 4) | spsSbox[low];
	}
}


#define ROUnfsrD(a,b) ((key[a >> 3]>>(a & 7))&1 << b)
u8  round_key()
{
	u8 r1 = (A[15] ^ B[0] >> 8) & 0xff, r2 = (A[14] ^ B[1] >> 8) & 0xff, r3 = (A[12] ^ B[2] >> 8) & 0xff, r4 = (A[11] >> 8 ^ B[3]) & 0xff,
		r5 = (A[8] ^ B[5]) & 0xff, r6 = (A[3] ^ B[8] >> 8) & 0xff, r7 = (A[0] ^ B[11] >> 8) & 0xff, r8 = (A[0] >> 8 ^ B[12]) & 0xff;

	u8 kt = ROUnfsrD(r1, 7) | ROUnfsrD(r2, 6) | ROUnfsrD(r3, 5) | ROUnfsrD(r4, 4) | ROUnfsrD(r5, 3) | ROUnfsrD(r6, 2) | ROUnfsrD(r7, 1) | ROUnfsrD(r8, 0);
	return kt;
}


//生成配置文件
void produce_config()
{
	u8 config[20] = { 0xc6, 0xda, 0x3f, 0x5c, 0x28, 0x6e, 0x9e, 0x1e, 0x3b, 0x18, 0x22, 0x9c, 0x2a, 0x23, 0x0c, 0x4f, 0x2a, 0x54, 0xe4, 0x37 };

	config1 = (config[0] << 8) | config[1];
	config3 = (config[2] << 8) | config[3];
	config4 = config[4];
	for (int i = 5; i < 20; ++i)
	{
		config2[i - 5] = config[i];
	}


	reflux = config4 >> 2;
	refluxHigh = reflux >> 3;
	refluxLow = reflux & 0b111;
	config_round = int(config4 & 0b11);



	//矩阵填充
	int bitIndex = 0;  // 当前处理的比特索引
	for (int i = 0; i < 16; ++i) {
		for (int j = i + 1; j < 16; ++j) {
			if (bitIndex >= 120) break;  // 确保不超出120比特

			int byteIndex = bitIndex / 8;
			int bitPos = bitIndex % 8;
			unsigned char bitValue = (config2[byteIndex] >> bitPos) & 1;  // 提取对应比特

			M[i][j] = bitValue;  // 填充上三角部分
			++bitIndex;
		}
	}

	//alpha填充
	for (int i = 0; i < 16; ++i) {
		// 提取config1的第i位（从最低位开始）
		int bitValue = (config1 >> i) & 1;
		alpha[i] = bitValue;
	}

}



void renew(u8 Wi)
{
	//控制系数

	bool temp[16] = { 0 };

	//alfarXW
	temp[0] = (nfsr_a[0] ^ alpha[0] & (Wi >> 0)) & 1;
	temp[1] = (nfsr_a[1] ^ alpha[1] & (Wi << 1)) & 1;
	temp[2] = (nfsr_a[2] ^ alpha[2] & (Wi >> 2)) & 1;
	temp[3] = (nfsr_a[3] ^ alpha[3] & (Wi >> 3)) & 1;
	temp[4] = (nfsr_b[0] ^ alpha[4] & (Wi >> 4)) & 1;
	temp[5] = (nfsr_b[1] ^ alpha[5] & (Wi >> 5)) & 1;
	temp[6] = (nfsr_b[2] ^ alpha[6] & (Wi >> 6)) & 1;
	temp[7] = (nfsr_b[3] ^ alpha[7] & (Wi >> 7)) & 1;
	temp[8] = (nfsr_c[0] ^ alpha[8] & (Wi >> 0)) & 1;
	temp[9] = (nfsr_c[1] ^ alpha[9] & (Wi << 1)) & 1;
	temp[10] = (nfsr_c[2] ^ alpha[10] & (Wi >> 2)) & 1;
	temp[11] = (nfsr_c[3] ^ alpha[11] & (Wi >> 3)) & 1;
	temp[12] = (nfsr_d[0] ^ alpha[12] & (Wi >> 4)) & 1;
	temp[13] = (nfsr_d[1] ^ alpha[13] & (Wi >> 5)) & 1;
	temp[14] = (nfsr_d[2] ^ alpha[14] & (Wi >> 6)) & 1;
	temp[15] = (nfsr_d[3] ^ alpha[15] & (Wi >> 7)) & 1;

	bool new_M[16] = { 0 };

	//矩阵M乘法
	new_M[0] = M[0][0] & temp[0] ^ M[0][1] & temp[1] ^ M[0][2] & temp[2] ^ M[0][3] & temp[3] ^ M[0][4] & temp[4] ^ M[0][5] & temp[5] ^ M[0][6] & temp[6] ^ M[0][7] & temp[7] ^ M[0][8] & temp[8] ^
		M[0][9] & temp[9] ^ M[0][10] & temp[10] ^ M[0][11] & temp[11] ^ M[0][12] & temp[12] ^ M[0][13] & temp[13] ^ M[0][14] & temp[14] ^ M[0][15] & temp[15];

	new_M[1] = M[1][0] & temp[0] ^ M[1][1] & temp[1] ^ M[1][2] & temp[2] ^ M[1][3] & temp[3] ^ M[1][4] & temp[4] ^ M[1][5] & temp[5] ^ M[1][6] & temp[6] ^ M[1][7] & temp[7] ^ M[1][8] & temp[8] ^
		M[1][9] & temp[9] ^ M[1][10] & temp[10] ^ M[1][11] & temp[11] ^ M[1][12] & temp[12] ^ M[1][13] & temp[13] ^ M[1][14] & temp[14] ^ M[1][15] & temp[15];

	new_M[2] = M[2][0] & temp[0] ^ M[2][1] & temp[1] ^ M[2][2] & temp[2] ^ M[2][3] & temp[3] ^ M[2][4] & temp[4] ^ M[2][5] & temp[5] ^ M[2][6] & temp[6] ^ M[2][7] & temp[7] ^ M[2][8] & temp[8] ^
		M[2][9] & temp[9] ^ M[2][10] & temp[10] ^ M[2][11] & temp[11] ^ M[2][12] & temp[12] ^ M[2][13] & temp[13] ^ M[2][14] & temp[14] ^ M[2][15] & temp[15];

	new_M[3] = M[3][0] & temp[0] ^ M[3][1] & temp[1] ^ M[3][2] & temp[2] ^ M[3][3] & temp[3] ^ M[3][4] & temp[4] ^ M[3][5] & temp[5] ^ M[3][6] & temp[6] ^ M[3][7] & temp[7] ^ M[3][8] & temp[8] ^
		M[3][9] & temp[9] ^ M[3][10] & temp[10] ^ M[3][11] & temp[11] ^ M[3][12] & temp[12] ^ M[3][13] & temp[13] ^ M[3][14] & temp[14] ^ M[3][15] & temp[15];

	new_M[4] = M[4][0] & temp[0] ^ M[4][1] & temp[1] ^ M[4][2] & temp[2] ^ M[4][3] & temp[3] ^ M[4][4] & temp[4] ^ M[4][5] & temp[5] ^ M[4][6] & temp[6] ^ M[4][7] & temp[7] ^ M[4][8] & temp[8] ^
		M[4][9] & temp[9] ^ M[4][10] & temp[10] ^ M[4][11] & temp[11] ^ M[4][12] & temp[12] ^ M[4][13] & temp[13] ^ M[4][14] & temp[14] ^ M[4][15] & temp[15];

	new_M[5] = M[5][0] & temp[0] ^ M[5][1] & temp[1] ^ M[5][2] & temp[2] ^ M[5][3] & temp[3] ^ M[5][4] & temp[4] ^ M[5][5] & temp[5] ^ M[5][6] & temp[6] ^ M[5][7] & temp[7] ^ M[5][8] & temp[8] ^
		M[5][9] & temp[9] ^ M[5][10] & temp[10] ^ M[5][11] & temp[11] ^ M[5][12] & temp[12] ^ M[5][13] & temp[13] ^ M[5][14] & temp[14] ^ M[5][15] & temp[15];

	new_M[6] = M[6][6] & temp[6] ^ M[6][1] & temp[1] ^ M[6][2] & temp[2] ^ M[6][3] & temp[3] ^ M[6][4] & temp[4] ^ M[6][5] & temp[5] ^ M[6][6] & temp[6] ^ M[6][7] & temp[7] ^ M[6][8] & temp[8] ^
		M[6][9] & temp[9] ^ M[6][10] & temp[10] ^ M[6][11] & temp[11] ^ M[6][12] & temp[12] ^ M[6][13] & temp[13] ^ M[6][14] & temp[14] ^ M[6][15] & temp[15];

	new_M[7] = M[7][7] & temp[7] ^ M[7][1] & temp[1] ^ M[7][2] & temp[2] ^ M[7][3] & temp[3] ^ M[7][4] & temp[4] ^ M[7][5] & temp[5] ^ M[7][6] & temp[6] ^ M[7][7] & temp[7] ^ M[7][8] & temp[8] ^
		M[7][9] & temp[9] ^ M[7][10] & temp[10] ^ M[7][11] & temp[11] ^ M[7][12] & temp[12] ^ M[7][13] & temp[13] ^ M[7][14] & temp[14] ^ M[7][15] & temp[15];

	new_M[8] = M[8][0] & temp[0] ^ M[8][1] & temp[1] ^ M[8][2] & temp[2] ^ M[8][3] & temp[3] ^ M[8][4] & temp[4] ^ M[8][5] & temp[5] ^ M[8][6] & temp[6] ^ M[8][7] & temp[7] ^ M[8][8] & temp[8] ^
		M[8][9] & temp[9] ^ M[8][10] & temp[10] ^ M[8][11] & temp[11] ^ M[8][12] & temp[12] ^ M[8][13] & temp[13] ^ M[8][14] & temp[14] ^ M[8][15] & temp[15];

	new_M[9] = M[9][0] & temp[0] ^ M[9][1] & temp[1] ^ M[9][2] & temp[2] ^ M[9][3] & temp[3] ^ M[9][4] & temp[4] ^ M[9][5] & temp[5] ^ M[9][6] & temp[6] ^ M[9][7] & temp[7] ^ M[9][8] & temp[8] ^
		M[9][9] & temp[9] ^ M[9][10] & temp[10] ^ M[9][11] & temp[11] ^ M[9][12] & temp[12] ^ M[9][13] & temp[13] ^ M[9][14] & temp[14] ^ M[9][15] & temp[15];

	new_M[10] = M[10][0] & temp[0] ^ M[10][1] & temp[1] ^ M[10][2] & temp[2] ^ M[10][3] & temp[3] ^ M[10][4] & temp[4] ^ M[10][5] & temp[5] ^ M[10][6] & temp[6] ^ M[10][7] & temp[7] ^ M[10][8] & temp[8] ^
		M[10][9] & temp[9] ^ M[10][10] & temp[10] ^ M[10][11] & temp[11] ^ M[10][12] & temp[12] ^ M[10][13] & temp[13] ^ M[10][14] & temp[14] ^ M[10][15] & temp[15];

	new_M[11] = M[11][0] & temp[0] ^ M[11][1] & temp[1] ^ M[11][2] & temp[2] ^ M[11][3] & temp[3] ^ M[11][4] & temp[4] ^ M[11][5] & temp[5] ^ M[11][6] & temp[6] ^ M[11][7] & temp[7] ^ M[11][8] & temp[8] ^
		M[11][9] & temp[9] ^ M[11][10] & temp[10] ^ M[11][11] & temp[11] ^ M[11][12] & temp[12] ^ M[11][13] & temp[13] ^ M[11][14] & temp[14] ^ M[11][15] & temp[15];

	new_M[12] = M[12][0] & temp[0] ^ M[12][1] & temp[1] ^ M[12][2] & temp[2] ^ M[12][3] & temp[3] ^ M[12][4] & temp[4] ^ M[12][5] & temp[5] ^ M[12][6] & temp[6] ^ M[12][7] & temp[7] ^ M[12][8] & temp[8] ^
		M[12][9] & temp[9] ^ M[12][10] & temp[10] ^ M[12][11] & temp[11] ^ M[12][12] & temp[12] ^ M[12][13] & temp[13] ^ M[12][14] & temp[14] ^ M[12][15] & temp[15];

	new_M[13] = M[13][0] & temp[0] ^ M[13][1] & temp[1] ^ M[13][2] & temp[2] ^ M[13][3] & temp[3] ^ M[13][4] & temp[4] ^ M[13][5] & temp[5] ^ M[13][6] & temp[6] ^ M[13][7] & temp[7] ^ M[13][8] & temp[8] ^
		M[13][9] & temp[9] ^ M[13][10] & temp[10] ^ M[13][11] & temp[11] ^ M[13][12] & temp[12] ^ M[13][13] & temp[13] ^ M[13][14] & temp[14] ^ M[13][15] & temp[15];

	new_M[14] = M[14][0] & temp[0] ^ M[14][1] & temp[1] ^ M[14][2] & temp[2] ^ M[14][3] & temp[3] ^ M[14][4] & temp[4] ^ M[14][5] & temp[5] ^ M[14][6] & temp[6] ^ M[14][7] & temp[7] ^ M[14][8] & temp[8] ^
		M[14][9] & temp[9] ^ M[14][10] & temp[10] ^ M[14][11] & temp[11] ^ M[14][12] & temp[12] ^ M[14][13] & temp[13] ^ M[14][14] & temp[14] ^ M[14][15] & temp[15];

	new_M[15] = M[15][0] & temp[0] ^ M[15][1] & temp[1] ^ M[15][2] & temp[2] ^ M[15][3] & temp[3] ^ M[15][4] & temp[4] ^ M[15][5] & temp[5] ^ M[15][6] & temp[6] ^ M[15][7] & temp[7] ^ M[15][8] & temp[8] ^
		M[15][9] & temp[9] ^ M[15][10] & temp[10] ^ M[15][11] & temp[11] ^ M[15][12] & temp[12] ^ M[15][13] & temp[13] ^ M[15][14] & temp[14] ^ M[15][15] & temp[15];

	temp[0] = (nfsr_a[0] >> 6 ^ nfsr_a[0] >> 4 & nfsr_a[0] >> 3 ^ new_M[0]) & 1;
	temp[1] = (nfsr_a[1] >> 5 ^ nfsr_a[1] >> 4 & nfsr_a[1] >> 3 ^ new_M[1]) & 1;
	temp[2] = (nfsr_a[2] >> 3 ^ nfsr_a[2] >> 4 & nfsr_a[2] >> 5 ^ new_M[2]) & 1;
	temp[3] = (nfsr_a[3] >> 2 ^ nfsr_a[3] >> 4 & nfsr_a[3] >> 5 ^ new_M[3]) & 1;
	temp[4] = (nfsr_b[0] >> 6 ^ nfsr_b[0] >> 4 & nfsr_b[0] >> 3 ^ new_M[4]) & 1;
	temp[5] = (nfsr_b[1] >> 5 ^ nfsr_b[1] >> 4 & nfsr_b[1] >> 3 ^ new_M[5]) & 1;
	temp[6] = (nfsr_b[2] >> 3 ^ nfsr_b[2] >> 4 & nfsr_b[2] >> 5 ^ new_M[6]) & 1;
	temp[7] = (nfsr_b[3] >> 2 ^ nfsr_b[3] >> 4 & nfsr_b[3] >> 5 ^ new_M[7]) & 1;
	temp[8] = (nfsr_c[0] >> 6 ^ nfsr_c[0] >> 4 & nfsr_c[0] >> 3 ^ new_M[8]) & 1;
	temp[9] = (nfsr_c[1] >> 5 ^ nfsr_c[1] >> 4 & nfsr_c[1] >> 3 ^ new_M[9]) & 1;
	temp[10] = (nfsr_c[2] >> 3 ^ nfsr_c[2] >> 4 & nfsr_c[2] >> 5 ^ new_M[10]) & 1;
	temp[11] = (nfsr_c[3] >> 2 ^ nfsr_c[3] >> 4 & nfsr_c[3] >> 5 ^ new_M[11]) & 1;
	temp[12] = (nfsr_d[0] >> 6 ^ nfsr_d[0] >> 4 & nfsr_d[0] >> 3 ^ new_M[12]) & 1;
	temp[13] = (nfsr_d[1] >> 5 ^ nfsr_d[1] >> 4 & nfsr_d[1] >> 3 ^ new_M[13]) & 1;
	temp[14] = (nfsr_d[2] >> 3 ^ nfsr_d[2] >> 4 & nfsr_d[2] >> 5 ^ new_M[14]) & 1;
	temp[15] = (nfsr_d[3] >> 2 ^ nfsr_d[3] >> 4 & nfsr_d[3] >> 5 ^ new_M[15]) & 1;


	nfsr_a[0] = (nfsr_a[0] << 1) & 0xff | temp[0];
	nfsr_a[1] = (nfsr_a[1] << 1) & 0xff | temp[1];
	nfsr_a[2] = (nfsr_a[2] << 1) & 0xff | temp[2];
	nfsr_a[3] = (nfsr_a[3] << 1) & 0xff | temp[3];
	nfsr_b[0] = (nfsr_b[0] << 1) & 0xff | temp[4];
	nfsr_b[1] = (nfsr_b[1] << 1) & 0xff | temp[5];
	nfsr_b[2] = (nfsr_b[2] << 1) & 0xff | temp[6];
	nfsr_b[3] = (nfsr_b[3] << 1) & 0xff | temp[7];
	nfsr_c[0] = (nfsr_c[0] << 1) & 0xff | temp[8];
	nfsr_c[1] = (nfsr_c[1] << 1) & 0xff | temp[9];
	nfsr_c[2] = (nfsr_c[2] << 1) & 0xff | temp[10];
	nfsr_c[3] = (nfsr_c[3] << 1) & 0xff | temp[11];
	nfsr_d[0] = (nfsr_d[0] << 1) & 0xff | temp[12];
	nfsr_d[1] = (nfsr_d[1] << 1) & 0xff | temp[13];
	nfsr_d[2] = (nfsr_d[2] << 1) & 0xff | temp[14];
	nfsr_d[3] = (nfsr_d[3] << 1) & 0xff | temp[15];

}

bitset<256> convertToBitset(int M[16][16])
{
	bitset<256> bits;
	for (size_t i = 0; i < 16; ++i)
	{
		for (size_t j = 0; j < 16; ++j)
		{
			size_t pos = i * 16 + j;    // 计算位位置
			if (M[i][j])
			{
				bits.set(pos);           // 若为真则设定位为 1
			}
		}
	}
	return bits;
}

bitset<128> arraysToBitset(const u8(&a)[4], const u8(&b)[4], const u8(&c)[4], const u8(&d)[4])
{
	bitset<128> result;
	u8 combined[16];
	for (int i = 0; i < 4; ++i) {
		combined[i] = a[i];
		combined[i + 4] = b[i];
		combined[i + 8] = c[i];
		combined[i + 12] = d[i];
	}

	// 将每个字节的位设置到bitset中
	for (int i = 0; i < 16; ++i) {
		for (int j = 0; j < 8; ++j) {
			result[i * 8 + j] = (combined[i] >> j) & 1;
		}
	}
	return result;
}

void bitsetToArrays(const std::bitset<128>& bits)
{
	// 从bitset中提取16个字节
	u8 combined[16] = { 0 };

	for (int i = 0; i < 16; ++i) {
		for (int j = 0; j < 8; ++j) {
			if (bits[i * 8 + j]) {
				combined[i] |= (1 << j);
			}
		}
	}

	// 将16个字节拆分到4个数组中
	for (int i = 0; i < 4; ++i) {
		nfsr_a[i] = combined[i];
		nfsr_b[i] = combined[i + 4];
		nfsr_c[i] = combined[i + 8];
		nfsr_d[i] = combined[i + 12];
	}
}
bitset<16> matrix_vector_mult_optimized(const bitset<256>& M, const bitset<16>& a) //定义矩阵乘法
{
	bitset<16> result;
	for (int i = 0; i < 16; ++i) {
		// 提取矩阵的第i行 (16位)
		bitset<16> row = 0;
		for (int j = 0; j < 16; ++j) {
			row[j] = M[i * 16 + j];
		}
		// 行向量与输入向量按位AND
		bitset<16> tmp = row & a;
		// 奇偶校验：统计1的个数奇偶性
		result[i] = (tmp.count() & 1);
	}
	return result;
}
bitset<16>a = {0x1234};
bitset<16>NFSRFeedback;
void renewNFSR(u8 roundKey) //轮密钥
{
	bitset<128>NFSR = arraysToBitset(nfsr_a, nfsr_b, nfsr_c, nfsr_d);
	bitset<256>MF = convertToBitset(M);
	bitset<8>W= roundKey;
	bitset<16>W16 = bitset<16>(W.to_ulong()) << 8 | bitset<16>(W.to_ulong());
	bitset<16>tempBit = matrix_vector_mult_optimized(MF, NFSRFeedback ^ (a & W16)); //temp存储矩阵相乘的结果
	for (int i = 127; i >= 0; i--)  //递减，以便先移位再更新
	{
		if (i % 8 == 0)
		{
			NFSR[i] = NFSR[i + 1] ^ (NFSR[i + 3] & NFSR[i + 4]) ^ tempBit[i / 8];
		}
		else
		{
			NFSR[i] = NFSR[i - 1];
		}
	}
	for (int i = 0; i < 8; i++)
	{
		NFSRFeedback[i] = NFSR[i * 8];
	}
	bitsetToArrays(NFSR);
}

//初始化阶段
void init_cipher()
{
	for (int i = 0; i < 72 + config_round; i++)
	{

		for (int j = 0; j < 8; j++)
		{
			u16 u = mul_x(A[0], 0x4a6d) ^ A[7] ^ B[0];
			u16 v = mul_x(B[0], 0xcc87) ^ B[8] ^ A[0];

			for (int k = 0; k < 15; k++)
			{
				A[k] = A[k + 1];
				B[k] = B[k + 1];
			}
			A[15] = u;
			B[15] = v;

			renewNFSR(round_key());

		}




		state_0[0] = (A[0] ^ B[15]) >> 8;
		state_0[1] = (A[0] ^ B[15]) & 0xff;
		state_0[2] = (A[1] ^ B[14]) >> 8;
		state_0[3] = (A[1] ^ B[14]) & 0xff;
		state_0[4] = (A[2] ^ B[13]) >> 8;
		state_0[5] = (A[2] ^ B[13]) & 0xff;
		state_0[6] = (A[3] ^ B[12]) >> 8;
		state_0[7] = (A[3] ^ B[12]) & 0xff;
		state_0[8] = (A[4] ^ B[11]) >> 8;
		state_0[9] = (A[4] ^ B[11]) & 0xff;
		state_0[10] = (A[5] ^ B[10]) >> 8;
		state_0[11] = (A[5] ^ B[10]) & 0xff;
		state_0[12] = (A[6] ^ B[9]) >> 8;
		state_0[13] = (A[6] ^ B[9]) & 0xff;
		state_0[14] = (A[7] ^ B[8]) >> 8;
		state_0[15] = (A[7] ^ B[8]) & 0xff;


		//需要回流时，先把j的输入异或上i的输出，然后统一输出
		if (refluxHigh != refluxLow)
		{
			state_0[refluxLow << 2] ^= aesSbox[state_0[refluxHigh << 2]];
			state_0[(refluxLow << 2) - 1] ^= aesSbox[state_0[(refluxHigh << 2) - 1]];

			state_1[refluxLow << 2] ^= aesSbox[state_1[refluxHigh << 2]];
			state_1[(refluxLow << 2) - 1] ^= aesSbox[state_1[(refluxHigh << 2) - 1]];

			state_2[refluxLow << 2] ^= aesSbox[state_2[refluxHigh << 2]];
			state_2[(refluxLow << 2) - 1] ^= aesSbox[state_2[(refluxHigh << 2) - 1]];
		}


		for (int v = 0; v < 16; ++v)
		{
			if (((config3 >> v) & 1) == 1)
			{
				state_1[v] = aesSbox[state_0[v]];
				state_2[v] = aesSbox[state_1[v]];


				//输出反馈


			}
			else
			{
				//将8bit状态高四位和低四位各自和两个4bitS盒输出

				state_1[v] = (spsSbox[state_0[v] >> 4]) << 4 | spsSbox[state_0[v] & 0x0f];
				state_2[v] = (spsSbox[state_1[v] >> 4]) << 4 | spsSbox[state_1[v] & 0x0f];

				//输出反馈

			}

		}


	}

}

void out_kstream(int keystream_size)
{
	ofstream outputFile;
	outputFile.open("ztff.bin", ios::binary);


	for (int i = 0; i < keystream_size; i++)
	{
		for (int j = 0; j < 8; j++)
		{
			u16 u = mul_x(A[0], 0x4a6d) ^ A[7] ^ B[0];
			u16 v = mul_x(B[0], 0xcc87) ^ B[8] ^ A[0];

			for (int k = 0; k < 15; k++)
			{
				A[k] = A[k + 1];
				B[k] = B[k + 1];
			}
			A[15] = u;
			B[15] = v;

			renewNFSR(round_key());

		}




		state_0[0] = (A[0] ^ B[15]) >> 8;
		state_0[1] = (A[0] ^ B[15]) & 0xff;
		state_0[2] = (A[1] ^ B[14]) >> 8;
		state_0[3] = (A[1] ^ B[14]) & 0xff;
		state_0[4] = (A[2] ^ B[13]) >> 8;
		state_0[5] = (A[2] ^ B[13]) & 0xff;
		state_0[6] = (A[3] ^ B[12]) >> 8;
		state_0[7] = (A[3] ^ B[12]) & 0xff;
		state_0[8] = (A[4] ^ B[11]) >> 8;
		state_0[9] = (A[4] ^ B[11]) & 0xff;
		state_0[10] = (A[5] ^ B[10]) >> 8;
		state_0[11] = (A[5] ^ B[10]) & 0xff;
		state_0[12] = (A[6] ^ B[9]) >> 8;
		state_0[13] = (A[6] ^ B[9]) & 0xff;
		state_0[14] = (A[7] ^ B[8]) >> 8;
		state_0[15] = (A[7] ^ B[8]) & 0xff;


		//需要回流时，先把j的输入异或上i的输出
		if (refluxHigh != refluxLow)
		{
			state_0[refluxLow << 2] ^= aesSbox[state_0[refluxHigh << 2]];
			state_0[(refluxLow << 2) - 1] ^= aesSbox[state_0[(refluxHigh << 2) - 1]];

			state_1[refluxLow << 2] ^= aesSbox[state_1[refluxHigh << 2]];
			state_1[(refluxLow << 2) - 1] ^= aesSbox[state_1[(refluxHigh << 2) - 1]];

			state_2[refluxLow << 2] ^= aesSbox[state_2[refluxHigh << 2]];
			state_2[(refluxLow << 2) - 1] ^= aesSbox[state_2[(refluxHigh << 2) - 1]];

		}



		for (int v = 0; v < 16; ++v)
		{
			if (((config3 >> v) & 1) == 1)
			{
				state_1[v] = aesSbox[state_0[v]];
				state_2[v] = aesSbox[state_1[v]];

			}
			else
			{
				state_1[v] = (spsSbox[state_0[v] >> 4]) << 4 | spsSbox[state_0[v] & 0x0f];
				state_2[v] = (spsSbox[state_1[v] >> 4]) << 4 | spsSbox[state_1[v] & 0x0f];
			}

		}

		
		u8 t0 = nfsr_a[0] ^ state_2[0];
		u8 t1 = nfsr_a[1] ^ state_2[1];
		u8 t2 = nfsr_a[2] ^ state_2[2];
		u8 t3 = nfsr_a[3] ^ state_2[3];
		u8 t4 = nfsr_b[0] ^ state_2[4];
		u8 t5 = nfsr_b[1] ^ state_2[5];
		u8 t6 = nfsr_b[2] ^ state_2[6];
		u8 t7 = nfsr_b[3] ^ state_2[7];
		u8 t8 = nfsr_c[0] ^ state_2[8];
		u8 t9 = nfsr_c[1] ^ state_2[9];
		u8 t10 = nfsr_c[2] ^ state_2[10];
		u8 t11 = nfsr_c[3] ^ state_2[11];
		u8 t12 = nfsr_d[0] ^ state_2[12];
		u8 t13 = nfsr_d[1] ^ state_2[13];
		u8 t14 = nfsr_d[2] ^ state_2[14];
		u8 t15 = nfsr_d[3] ^ state_2[15];
				

				/*
		u8 t0 = nfsr_a[0];
		u8 t1 = nfsr_a[1];
		u8 t2 = nfsr_a[2];
		u8 t3 = nfsr_a[3];
		u8 t4 = nfsr_b[0];
		u8 t5 = nfsr_b[1];
		u8 t6 = nfsr_b[2];
		u8 t7 = nfsr_b[3];
		u8 t8 = nfsr_c[0];
		u8 t9 = nfsr_c[1];
		u8 t10 = nfsr_c[2];
		u8 t11 = nfsr_c[3];
		u8 t12 = nfsr_d[0];
		u8 t13 = nfsr_d[1];
		u8 t14 = nfsr_d[2];
		u8 t15 = nfsr_d[3];*/

		outputFile.write(reinterpret_cast<const char*>(&(t0)), sizeof(t0));
		outputFile.write(reinterpret_cast<const char*>(&(t1)), sizeof(t1));
		outputFile.write(reinterpret_cast<const char*>(&(t2)), sizeof(t2));
		outputFile.write(reinterpret_cast<const char*>(&(t3)), sizeof(t3));
		outputFile.write(reinterpret_cast<const char*>(&(t4)), sizeof(t4));
		outputFile.write(reinterpret_cast<const char*>(&(t5)), sizeof(t5));
		outputFile.write(reinterpret_cast<const char*>(&(t6)), sizeof(t6));
		outputFile.write(reinterpret_cast<const char*>(&(t7)), sizeof(t7));
		outputFile.write(reinterpret_cast<const char*>(&(t8)), sizeof(t8));
		outputFile.write(reinterpret_cast<const char*>(&(t9)), sizeof(t9));
		outputFile.write(reinterpret_cast<const char*>(&(t10)), sizeof(t10));
		outputFile.write(reinterpret_cast<const char*>(&(t11)), sizeof(t11));
		outputFile.write(reinterpret_cast<const char*>(&(t12)), sizeof(t12));
		outputFile.write(reinterpret_cast<const char*>(&(t13)), sizeof(t13));
		outputFile.write(reinterpret_cast<const char*>(&(t14)), sizeof(t14));
		outputFile.write(reinterpret_cast<const char*>(&(t15)), sizeof(t15));


		/*//输出
		cout << hex << (int)t0 << " ";
		cout << hex << (int)t1 << " ";
		cout << hex << (int)t2 << " ";
		cout << hex << (int)t3 << " ";
		cout << hex << (int)t4 << " ";
		cout << hex << (int)t5 << " ";
		cout << hex << (int)t6 << " ";
		cout << hex << (int)t7 << " ";
		cout << hex << (int)t8 << " ";
		cout << hex << (int)t9 << " ";
		cout << hex << (int)t10 << " ";
		cout << hex << (int)t11 << " ";
		cout << hex << (int)t12 << " ";
		cout << hex << (int)t13 << " ";
		cout << hex << (int)t14 << " ";
		cout << hex << (int)t15 << " ";*/

	}

	outputFile.close();
}

