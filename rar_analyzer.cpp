// Анализатор RAR4-архива
#include <iostream>
#include <fstream>
#include <vector>
#include <cstdint>

using namespace std;

const size_t SIGNATURE_SIZE = 7;
const uint8_t RAR4_SIGNATURE[SIGNATURE_SIZE] = { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00 };

// ---------- Структуры заголовков (выравнивание 1 байт) ----------
#pragma pack(push, 1)

// Базовый заголовок, общий для всех блоков
struct rar_header
{
    uint16_t header_crc;    // контрольная сумма заголовка
    uint8_t  header_type;   // тип заголовка
    uint16_t header_flags;  // флаги
    uint16_t header_size;   // полный размер заголовка
};

// Атрибуты файла, идут сразу после rar_header в блоке FILE_HEAD
struct rar_header_atribut
{
    uint32_t PackSize;      // размер сжатых данных
    uint32_t UnpSize;       // размер исходного файла
    uint8_t  HostOS;        // ОС, в которой создан архив
    uint32_t FileCRC;       // CRC32 файла
    uint32_t FileTime;      // время изменения (DOS-формат)
    uint8_t  UnpVer;        // версия для распаковки
    uint8_t  Method;        // метод сжатия (0x30..0x35)
    uint16_t NameSize;      // длина имени файла
    uint32_t FileAttr;      // атрибуты файла
};

#pragma pack(pop)

static_assert(sizeof(rar_header) == 7, "rar_header must be 7 bytes");
static_assert(sizeof(rar_header_atribut) == 25, "rar_header_atribut must be 25 bytes");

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

    // Обход заголовков: пропускаем сигнатуру и идём от заголовка к заголовку
    const uint8_t FILE_HEAD = 0x74;
    const uint8_t ENDARC_HEAD = 0x7b;
    size_t pos = SIGNATURE_SIZE;
    int fileCount = 0;

    while (pos + sizeof(rar_header) <= static_cast<size_t>(fileSize))
    {
        rar_header* p_header = reinterpret_cast<rar_header*>(&rar_data[pos]);
        if (p_header->header_size < sizeof(rar_header))
            break;

        size_t dataSize = 0;
        if (p_header->header_type == FILE_HEAD)
        {
            rar_header_atribut* p_attr =
                reinterpret_cast<rar_header_atribut*>(&rar_data[pos + sizeof(rar_header)]);

            // Имя лежит сразу после атрибутов: 7 + 25 = 32 байта от начала заголовка
            string name(&rar_data[pos + 32], p_attr->NameSize);

            fileCount++;
            cout << "Файл #" << fileCount << ": " << name << endl;
            cout << "  Сжатый размер: " << p_attr->PackSize << endl;
            cout << "  Исходный размер: " << p_attr->UnpSize << endl;
            cout << "  Метод: 0x" << hex << int(p_attr->Method) << endl;
            cout << "  CRC: 0x" << hex << p_attr->FileCRC << dec << endl;

            dataSize = p_attr->PackSize;   // за заголовком идут сжатые данные файла
        }
        else if (p_header->header_type == ENDARC_HEAD)
        {
            break;
        }

        pos += p_header->header_size + dataSize;
    }

    cout << "Найдено файлов: " << fileCount << endl;
    return 0;
}
