// Анализатор RAR4-архива
// Читает архив в память, обходит заголовки и выводит информацию о файлах.
//
// Использование: rar_analyzer [путь_к_архиву]
// Если путь не указан, открывается Example.rar из текущей папки.

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <iomanip>
#include <cstdint>

using namespace std;

// ---------- Константы формата RAR4 ----------
const uint8_t MARK_HEAD   = 0x72; // маркер (сигнатура)
const uint8_t MAIN_HEAD   = 0x73; // главный заголовок архива
const uint8_t FILE_HEAD   = 0x74; // заголовок файла
const uint8_t ENDARC_HEAD = 0x7b; // конец архива

const uint16_t LHD_LARGE      = 0x0100; // есть поля HighPackSize / HighUnpSize
const uint16_t LHD_LONG_BLOCK = 0x8000; // после заголовка идут данные (поле ADD_SIZE)
const uint16_t LHD_WINDOWMASK = 0x00E0; // размер словаря; значение 0xE0 = каталог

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
    uint32_t PackSize;      // размер сжатых данных (младшие 32 бита)
    uint32_t UnpSize;       // размер исходного файла (младшие 32 бита)
    uint8_t  HostOS;        // ОС, в которой создан архив
    uint32_t FileCRC;       // CRC32 файла
    uint32_t FileTime;      // время изменения (DOS-формат)
    uint8_t  UnpVer;        // версия, нужная для распаковки
    uint8_t  Method;        // метод сжатия (0x30..0x35)
    uint16_t NameSize;      // длина имени файла
    uint32_t FileAttr;      // атрибуты файла
};

#pragma pack(pop)

static_assert(sizeof(rar_header) == 7, "rar_header must be 7 bytes");
static_assert(sizeof(rar_header_atribut) == 25, "rar_header_atribut must be 25 bytes");

// ---------- Вспомогательные функции ----------
string methodName(uint8_t m)
{
    switch (m)
    {
    case 0x30: return "Store (без сжатия)";
    case 0x31: return "Fastest";
    case 0x32: return "Fast";
    case 0x33: return "Normal";
    case 0x34: return "Good";
    case 0x35: return "Best";
    default:   return "неизвестный";
    }
}

string hostOsName(uint8_t os)
{
    switch (os)
    {
    case 0: return "MS-DOS";
    case 1: return "OS/2";
    case 2: return "Windows";
    case 3: return "Unix";
    case 4: return "Mac OS";
    case 5: return "BeOS";
    default: return "неизвестная";
    }
}

void printHex(uint32_t value, int width)
{
    ios_base::fmtflags old = cout.flags();
    cout << "0x" << hex << uppercase << setw(width) << setfill('0') << value;
    cout.flags(old);
    cout << setfill(' ');
}

int main(int argc, char* argv[])
{
    const string path = (argc > 1) ? argv[1] : "Example.rar";

    // 1. Открыть файл в двоичном режиме
    ifstream rar_file(path, ios::binary);
    if (!rar_file.is_open())
    {
        cerr << "Ошибка: не удалось открыть файл " << path << endl;
        return 1;
    }

    // Определить размер файла
    rar_file.seekg(0, ios::end);
    streamoff end_pos = rar_file.tellg();
    rar_file.seekg(0, ios::beg);
    if (end_pos < 0)
    {
        cerr << "Ошибка: не удалось определить размер файла" << endl;
        return 1;
    }
    const uint64_t fileSize = static_cast<uint64_t>(end_pos);

    // 3. Считать данные архива в vector<char>
    vector<char> rar_data(static_cast<size_t>(fileSize), 0);
    if (fileSize > 0)
        rar_file.read(rar_data.data(), static_cast<streamsize>(fileSize));
    if (!rar_file)
    {
        cerr << "Ошибка: не удалось прочитать файл" << endl;
        return 1;
    }

    // 2. Проверить сигнатуру архива (7 байт)
    if (fileSize < SIGNATURE_SIZE)
    {
        cerr << "Ошибка: файл слишком мал для RAR-архива" << endl;
        return 1;
    }
    for (size_t i = 0; i < SIGNATURE_SIZE; i++)
    {
        if (static_cast<uint8_t>(rar_data[i]) != RAR4_SIGNATURE[i])
        {
            cerr << "Ошибка: сигнатура RAR4 не найдена (это не RAR4-архив)" << endl;
            return 1;
        }
    }

    cout << "=== Анализатор RAR4-архива ===" << endl;
    cout << "Файл: " << path << endl;
    cout << "Размер архива: " << fileSize << " байт" << endl;
    cout << "Сигнатура: RAR4 (корректна)" << endl << endl;

    // 4. Обход заголовков
    uint64_t pos = SIGNATURE_SIZE;   // пропускаем сигнатуру
    int headerCount = 0;
    int fileCount = 0;
    int dirCount = 0;
    uint64_t totalPacked = 0;
    uint64_t totalUnpacked = 0;
    bool endFound = false;

    while (pos + sizeof(rar_header) <= fileSize)
    {
        rar_header* p_header = reinterpret_cast<rar_header*>(&rar_data[static_cast<size_t>(pos)]);

        if (p_header->header_size < sizeof(rar_header) ||
            pos + p_header->header_size > fileSize)
        {
            cerr << "Предупреждение: повреждённый заголовок по смещению " << pos << endl;
            break;
        }

        headerCount++;
        uint64_t dataSize = 0; // размер данных, идущих после заголовка

        if (p_header->header_type == MAIN_HEAD)
        {
            cout << "[MAIN_HEAD] смещение " << pos << ", размер " << p_header->header_size
                 << ", флаги ";
            printHex(p_header->header_flags, 4);
            cout << endl << endl;
        }
        else if (p_header->header_type == FILE_HEAD)
        {
            const uint64_t minSize = sizeof(rar_header) + sizeof(rar_header_atribut);
            if (p_header->header_size < minSize)
            {
                cerr << "Предупреждение: слишком короткий FILE_HEAD по смещению " << pos << endl;
                break;
            }

            rar_header_atribut* p_attr = reinterpret_cast<rar_header_atribut*>(
                &rar_data[static_cast<size_t>(pos + sizeof(rar_header))]);

            uint64_t packSize = p_attr->PackSize;
            uint64_t unpSize  = p_attr->UnpSize;
            uint64_t nameOffset = pos + minSize;

            // Большие файлы (> 2 ГБ): после атрибутов идут старшие 32 бита размеров
            if (p_header->header_flags & LHD_LARGE)
            {
                if (p_header->header_size < minSize + 8)
                {
                    cerr << "Предупреждение: повреждённый FILE_HEAD по смещению " << pos << endl;
                    break;
                }
                const uint32_t* high = reinterpret_cast<const uint32_t*>(
                    &rar_data[static_cast<size_t>(nameOffset)]);
                packSize |= static_cast<uint64_t>(high[0]) << 32;
                unpSize  |= static_cast<uint64_t>(high[1]) << 32;
                nameOffset += 8;
            }

            // Имя файла (без завершающего нуля, длина берётся из NameSize)
            string name;
            if (nameOffset + p_attr->NameSize <= pos + p_header->header_size)
            {
                name.assign(&rar_data[static_cast<size_t>(nameOffset)], p_attr->NameSize);
                // при LHD_UNICODE после ASCII-части может идти нуль и кодированный хвост
                size_t zero = name.find('\0');
                if (zero != string::npos)
                    name.resize(zero);
            }
            else
            {
                name = "<имя повреждено>";
            }

            bool isDir = (p_header->header_flags & LHD_WINDOWMASK) == LHD_WINDOWMASK;
            if (isDir) dirCount++; else fileCount++;

            cout << (isDir ? "Каталог #" : "Файл #") << (isDir ? dirCount : fileCount) << endl;
            cout << "  Имя:                  " << name << endl;
            cout << "  Размер сжатых данных: " << packSize << " байт" << endl;
            cout << "  Размер исходного:     " << unpSize << " байт" << endl;
            cout << "  Метод сжатия:         ";
            printHex(p_attr->Method, 2);
            cout << " (" << methodName(p_attr->Method) << ")" << endl;
            cout << "  CRC файла:            ";
            printHex(p_attr->FileCRC, 8);
            cout << endl;
            cout << "  ОС создания:          " << hostOsName(p_attr->HostOS) << endl;
            cout << "  Смещение заголовка:   " << pos << endl << endl;

            totalPacked += packSize;
            totalUnpacked += unpSize;
            dataSize = packSize;
        }
        else if (p_header->header_type == ENDARC_HEAD)
        {
            cout << "[ENDARC_HEAD] смещение " << pos << " (конец архива)" << endl << endl;
            endFound = true;
            break;
        }
        else if (p_header->header_flags & LHD_LONG_BLOCK)
        {
            // Прочие блоки с данными: размер данных в поле ADD_SIZE после базового заголовка
            if (p_header->header_size >= sizeof(rar_header) + 4)
            {
                const uint32_t* add = reinterpret_cast<const uint32_t*>(
                    &rar_data[static_cast<size_t>(pos + sizeof(rar_header))]);
                dataSize = *add;
            }
        }

        pos += p_header->header_size + dataSize;
    }

    // 5. Общая информация об архиве
    cout << "=== Итого ===" << endl;
    cout << "Заголовков обработано:  " << headerCount << endl;
    cout << "Найдено файлов:         " << fileCount << endl;
    if (dirCount > 0)
        cout << "Найдено каталогов:      " << dirCount << endl;
    cout << "Общий сжатый размер:    " << totalPacked << " байт" << endl;
    cout << "Общий исходный размер:  " << totalUnpacked << " байт" << endl;
    if (totalUnpacked > 0)
    {
        double ratio = 100.0 * static_cast<double>(totalPacked) / static_cast<double>(totalUnpacked);
        cout << "Степень сжатия:         " << fixed << setprecision(1) << ratio << " %" << endl;
    }
    if (!endFound)
        cout << "Внимание: заголовок конца архива не найден." << endl;

    return 0;
}
