#include <windows.h>
#include "cipher.h"
#include <iostream>
#include <fstream>
#include <limits>
#include <cstdio>
#include <ctime> // 引入标准 C 时间库以使用 clock()

// keystream_size = 8,388,608 会生成 128 MB 的数据，进行性能测试
const int keystream_size = 8388608;

long long nstimer()
{
    // 初始化和配置
    produce_config();
    init_cipher();

    // 开始计时 (使用 clock() 函数)
    clock_t time_start = clock();

    // 运行密钥流生成（包含文件写入）
    out_kstream(keystream_size);

    // 结束计时 (使用 clock() 函数)
    clock_t time_over = clock();

    // 计算耗时，并转换为纳秒以兼容后续代码
    // (time_over - time_start) 的单位是时钟滴答数
    // CLOCKS_PER_SEC 是一秒内的时钟滴答数
    long long run_time = static_cast<long long>(((double)(time_over - time_start) / CLOCKS_PER_SEC) * 1000000000.0);
    
    printf("run_time：%lld ns\n", run_time);

    // 计算并输出生成速率
    if (run_time > 0)
    {
        double total_bytes = (double)keystream_size * 16;
        double time_in_seconds = (double)run_time / 1000000000.0;
        
        // 速率单位 Mbps (Megabits per second)
        double speed_mbps = (total_bytes * 8 / 1000000.0) / time_in_seconds;

        printf("生成速率：%.2f Mbps/s\n", speed_mbps);
    }

    return run_time;
}

int main()
{
    SetConsoleOutputCP(65001);

    // 在开始前删除旧文件
    remove("ztff.bin");

    std::cout << "性能测试钥流文件 'ztff.bin'..." << std::endl;

    nstimer();

    std::cout << "文件 'ztff.bin' 生成完毕。" << std::endl;
    std::cout << "程序结束" << std::endl;
    std::cout << "按 Enter 键退出..." << std::endl;
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    std::cin.get();
    
    return 0;
}