// Анализатор RAR4-архива
#include <iostream>
#include <fstream>
#include <vector>
#include <cstdint>

using namespace std;

const size_t SIGNATURE_SIZE = 7;
const uint8_t RAR4_SIGNATURE[SIGNATURE_SIZE] = { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00 };

int main(int argc, char* argv[])
{
    const string path = (argc > 1) ? argv[1] : "Example.rar";

    // Открыть файл в двоичном режиме
    ifstream rar_file(path, ios::binary);
    if (!rar_file.is_open())
    {
        cerr << "Ошибка: не удалось открыть файл " << path << endl;
        return 1;
    }

    // Определить размер файла
    rar_file.seekg(0, ios::end);
    streamoff fileSize = rar_file.tellg();
    rar_file.seekg(0, ios::beg);

    // Считать данные архива в vector<char>
    vector<char> rar_data(static_cast<size_t>(fileSize), 0);
    rar_file.read(rar_data.data(), fileSize);

    // Проверить сигнатуру (7 байт)
    if (static_cast<size_t>(fileSize) < SIGNATURE_SIZE)
    {
        cerr << "Ошибка: файл слишком мал для RAR-архива" << endl;
        return 1;
    }
    for (size_t i = 0; i < SIGNATURE_SIZE; i++)
    {
        if (static_cast<uint8_t>(rar_data[i]) != RAR4_SIGNATURE[i])
        {
            cerr << "Ошибка: сигнатура RAR4 не найдена" << endl;
            return 1;
        }
    }

    cout << "Файл: " << path << endl;
    cout << "Размер архива: " << fileSize << " байт" << endl;
    cout << "Сигнатура: RAR4 (корректна)" << endl;
    return 0;
}
